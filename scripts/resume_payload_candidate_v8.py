"""Resume bounded V8 diagnostics without rebuilding Java or scanning full PCAPs."""
import argparse,hashlib,json,os,subprocess,sys,zipfile
from pathlib import Path
from datetime import datetime

MARKERS=('LEGACY_CONTEXT_MISSING','PAYLOAD_EXPERIMENT_UNSUPPORTED_PACKET','PAYLOAD_EXPERIMENT_FRAGMENT_FALLBACK')

def sha(p):
    with p.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()

def markers(log):
    text=log.read_text(encoding='utf-8',errors='replace')
    return {m:text.count(m) for m in MARKERS}

def blocked(counts):
    return bool(counts['LEGACY_CONTEXT_MISSING'] or counts['PAYLOAD_EXPERIMENT_UNSUPPORTED_PACKET'])

def verify(path,expected):
    if not path.is_file() or sha(path)!=expected:raise ValueError(f'Missing or changed input: {path}')

def is_windows():
    return os.name=='nt'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
    p.add_argument('--audit-dir',type=Path,default=Path(r'D:\gnn-cyber-detection\artifacts\exporter_audit\payload_candidate_v8_20261202_235425_702583'))
    a=p.parse_args();root=a.project_root.resolve();audit=a.audit_dir.resolve()
    package=root/'tools/CICFlowMeter_payload_candidate_v8'
    # Expected code hashes are embedded below; verify before importing user-side helpers.
    for name,expected in EXPECTED_CODE.items():verify(package/name,expected)
    sys.path.insert(0,str(package))
    from payload_probe import FIXTURES
    from tuesday_fixtures import compare_tuesday
    import compare_regression
    provenance_path=audit/'experiment_manifest.json'
    provenance=json.loads(provenance_path.read_text(encoding='utf-8'))
    if provenance['profile']!='payload_candidate_v8':raise ValueError('Not a V8 experiment')
    manifest=json.loads((package/'manifest.json').read_text(encoding='utf-8'))
    configpath=root/'artifacts/preprocessing/numeric_preprocessor.json'
    verify(configpath,compare_regression.EXPECTED_PREPROCESSOR_SHA256)
    config=json.loads(configpath.read_text(encoding='utf-8'))
    candidate=audit/'CICFlowMeter-legacy-candidate.jar';verify(candidate,provenance['candidate_jar_sha256'])
    lib=audit/'runtime/CICFlowMeter-4.0/lib';native=lib/'native/jnetpcap.dll'
    verify(native,provenance['native_jnetpcap_sha256'])
    jars=[candidate]
    for name,expected in provenance['runtime_jar_hashes'].items():
        if name==candidate.name:continue
        path=lib/name;verify(path,expected);jars.append(path)
    extraction_path=audit/'tuesday_fixtures/extraction_report.json'
    extraction=json.loads(extraction_path.read_text(encoding='utf-8'))
    entries={r['original_record']:r for r in extraction['fixtures']}
    if len(entries)!=9 or set(entries)!={x['original_record'] for x in FIXTURES}:raise ValueError('Expected all nine cached fixtures')
    for x in FIXTURES:
        entry=entries[x['original_record']]
        for d in ('fwd','bwd'):
            if entry['packets'].get(d,0)!=x[d+'_packets']:raise ValueError('Cached fixture packet count differs')
        verify(audit/'tuesday_fixtures'/f"tuesday_{x['original_record']}.pcap",entry['pcap_sha256'])
    if not is_windows():raise RuntimeError('Native execution requires Windows')
    home=os.environ.get('JAVA_HOME')
    if not home:raise RuntimeError('JAVA_HOME is not set')
    java=Path(home)/'bin/java.exe'
    if not java.is_file():raise FileNotFoundError(java)
    version=subprocess.run([str(java),'-version'],capture_output=True,text=True,check=True)
    if '1.8.' not in version.stdout+version.stderr:raise ValueError('Expected Java 8')
    tracked={f:sha(f) for f in [*jars,native,configpath,provenance_path,extraction_path]}
    out=audit.parent/('payload_v8_resume_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(exist_ok=False)
    print('Resume directory:',out,flush=True)
    print('Reusing verified candidate and nine small PCAPs; no full capture scan.',flush=True)
    bundle_files=[(provenance_path,'original/experiment_manifest.json'),(extraction_path,'original/extraction_report.json')]
    monday=[];compare_regression.FROZEN_JAR_SHA=provenance['candidate_jar_sha256']
    for task in manifest['tasks']:
        name=task['name'];log=audit/(name+'_export.log');csv=audit/'flows'/name/(task['pcap']+'_Flow.csv')
        refs_path=package/'fixtures'/task['references'];verify(refs_path,manifest['fixture_sha256'][task['references']])
        refs=json.loads(refs_path.read_text(encoding='utf-8'));status={'task':name,'reference_flows':len(refs)}
        if not log.is_file() or not csv.is_file():
            status.update(status='missing_previous_output',valid_result=False)
        else:
            warning=markers(log);status['log_markers']=warning
            tracked[log]=sha(log);tracked[csv]=sha(csv)
            bundle_files.extend([(log,'original/'+log.name),(csv,'original/flows/'+name+'/'+csv.name)])
            if blocked(warning):
                status.update(status='blocked_by_exporter_warning',valid_result=False,exact_75_feature_matches=None)
            else:
                comparison=compare_regression.compare(csv,refs,config)
                status.update(status='compared',valid_result=True,summary=comparison['summary'],
                    exact_75_feature_matches=sum(r.get('exactly_equal_float32_features')==75 for r in comparison['records']))
                report=out/(name+'_comparison.json');report.write_text(json.dumps(comparison,indent=2),encoding='utf-8');bundle_files.append((report,report.name))
        monday.append(status)
    tuesday=[]
    for x in FIXTURES:
        name='tuesday_'+str(x['original_record']);cap=audit/'tuesday_fixtures'/(name+'.pcap')
        verify(cap,entries[x['original_record']]['pcap_sha256']);tracked[cap]=sha(cap)
        dest=out/name;dest.mkdir();log=out/(name+'_export.log')
        command=[str(java),'-Xmx512m',f'-Djava.library.path={lib / "native"}','-cp',os.pathsep.join(map(str,jars)),
                 'cic.cs.unb.ca.ifm.Cmd',str(cap),str(dest)]
        with log.open('w',encoding='utf-8') as h:
            run=subprocess.run(command,cwd=out,stdout=h,stderr=subprocess.STDOUT)
        warning=markers(log);csv=dest/(cap.name+'_Flow.csv')
        r={'original_record':x['original_record'],'exit_code':run.returncode,'log_markers':warning,'passed':False}
        if run.returncode or blocked(warning) or warning['PAYLOAD_EXPERIMENT_FRAGMENT_FALLBACK']:
            r['status']='blocked_by_exporter_error_or_warning'
        elif not csv.is_file():r['status']='missing_export_csv'
        else:
            r.update(compare_tuesday(csv,x));r['status']='core_match' if r['passed'] else 'core_mismatch'
        tuesday.append(r);bundle_files.append((log,log.name))
        if csv.is_file():bundle_files.append((csv,name+'/'+csv.name))
        print(name,r['status'],flush=True)
    for path,expected in tracked.items():verify(path,expected)
    report={'status':'bounded_diagnostics_complete','candidate_jar_sha256':provenance['candidate_jar_sha256'],
        'source_audit':str(audit),'monday_tasks':monday,'tuesday_examples':tuesday,
        'tuesday_core_matches':sum(r['passed'] for r in tuesday),'tuesday_total_examples':len(tuesday),
        'full_exporter_compatibility_established':False,'fragment_semantics_validated':False,
        'model_inference_performed':False,'full_capture_scanned':False,'candidate_rebuilt':False,
        'original_artifacts_modified':False,
        'limitations':['Monday tasks with unsupported packets are blocked, not passes.',
        'Unmatched Monday reference flows remain failures; do not ignore them.',
        'Tuesday tests selected bounded examples and core fields, not all 75 features or complete graphs.',
        'Candidate remains experimental; no live deployment approval.']}
    summary=out/'resume_report.json';summary.write_text(json.dumps(report,indent=2),encoding='utf-8');bundle_files.append((summary,summary.name))
    script=Path(__file__).resolve();bundle_files.append((script,script.name))
    zip_path=out/'payload_candidate_v8_resume_results.zip'
    with zipfile.ZipFile(zip_path,'x',zipfile.ZIP_DEFLATED) as z:
        for path,name in bundle_files:z.write(path,name)
    print('\nDIAGNOSTICS COMPLETE — compatibility remains unapproved')
    print('Tuesday core matches:',report['tuesday_core_matches'],'/',len(tuesday))
    print('Upload:',zip_path)

EXPECTED_CODE = {'payload_probe.py': 'f293f68a9ea9af27891f6857ddb6735f3f830cc1c1ae36dc89c14564400b5c27', 'tuesday_fixtures.py': '727a5a145a9ee5d01c3673fa9b01608b935721a2d3ce72871d9419f1c5a95b11', 'compare_regression.py': 'a19c924f707f6cea0e0340f6681a7d78aef5138b1ce53f6b2b7ac2dfe3d45b1d', 'packet_audit_support.py': '4bcb1e686f7943085e446b8aacb770e292e7c9317e1866bf6bab886e736ea369', 'verify_long.py': 'db22bac7b9643a1a6dabdfc921221f852b971a85474455b257098847d84ce19c', 'check_model_features.py': '68185c69fc744dca566e0cc24c2a661c179d0731e05b333fea50f999c0cea0d9', 'context_experiment.py': 'f274c7717304a3982c9813a307ef58224c2128e7b5151917aa4b3188921e6c3a', 'manifest.json': 'aa9fba2078f16a8d8509efd14f0afe3718f4176f09470acc5a0b57bc61916e40'}
if __name__=='__main__':
    try:main()
    except Exception as e:print('RESUME STOPPED:',e,file=sys.stderr);sys.exit(1)

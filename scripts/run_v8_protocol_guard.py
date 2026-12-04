"""Build isolated V8 outer-protocol guard and replay existing small fixtures only."""
import argparse,hashlib,json,os,subprocess,sys,zipfile,csv,struct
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


def patch_reader(source):
    # Change only branch selection in the two IPv4 methods. Keep IPv6 unchanged.
    start=source.index('private BasicPacketInfo getIpv4Info(')
    end=source.index('private BasicPacketInfo getIpv6Info(',start)
    part=source[start:end]
    for token,proto,field in [('tcp',6,'tcp'),('udp',17,'udp')]:
        old='packet.hasHeader(this.'+token+')'
        if part.count(old)!=1:raise ValueError('Unexpected instance IPv4 reader')
        new=('packet.getUByte(ipv4.getOffset() + 9) == '+str(proto)
            +' && '+old+' && '+field+'.getOffset() == ipv4.getOffset() + ((packet.getUByte(ipv4.getOffset()) & 15) * 4)')
        part=part.replace(old,new)
    source=source[:start]+part+source[end:]
    start=source.index('private static BasicPacketInfo getIpv4Info(')
    part=source[start:]
    for token,proto in [('Tcp',6),('Udp',17)]:
        old='packet.hasHeader(protocol.get'+token+'())'
        if part.count(old)!=1:raise ValueError('Unexpected static IPv4 reader')
        new=('packet.getUByte(protocol.getIpv4().getOffset() + 9) == '+str(proto)
            +' && '+old+' && protocol.get'+token+'().getOffset() == protocol.getIpv4().getOffset() + ((packet.getUByte(protocol.getIpv4().getOffset()) & 15) * 4)')
        part=part.replace(old,new)
    return source[:start]+part

def export(java,jars,lib,cap,dest,log):
    dest.mkdir(parents=True,exist_ok=False)
    with log.open('w',encoding='utf-8') as h:
        result=subprocess.run([str(java),'-Xmx512m',f'-Djava.library.path={lib / "native"}',
            '-cp',os.pathsep.join(map(str,jars)),'cic.cs.unb.ca.ifm.Cmd',str(cap),str(dest)],
            cwd=dest,stdout=h,stderr=subprocess.STDOUT)
    return result.returncode


def extract_icmp_probe(source,destination):
    targets={1499083001708710,1499083003207582,1499083004707590}
    found=[]
    with source.open('rb') as h,destination.open('xb') as w:
        header=h.read(24)
        if header[:4]!=b'\xd4\xc3\xb2\xa1':raise ValueError('Expected reviewed little-endian microsecond fixture')
        w.write(header)
        while True:
            record=h.read(16)
            if not record:break
            if len(record)!=16:raise ValueError('Truncated packet header')
            sec,us,cap,wire=struct.unpack('<IIII',record)
            if cap>16*1024*1024:raise ValueError('Unexpected packet size')
            packet=h.read(cap)
            if len(packet)!=cap:raise ValueError('Truncated packet')
            time=sec*1000000+us
            if time in targets:
                if len(packet)!=70 or packet[12:14]!=b'\x08\x00' or packet[23]!=1 or packet[34:36]!=b'\x03\x03':raise ValueError('ICMP probe differs')
                found.append(time);w.write(record);w.write(packet)
    if len(found)!=3 or set(found)!=targets:raise ValueError('Expected three unique ICMP packets')
    return found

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
    out=audit.parent/('v8_protocol_guard_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(exist_ok=False)
    print('Experiment directory:',out,flush=True)
    print('Building isolated outer-protocol guard; using small cached fixtures only.',flush=True)
    original_candidate=candidate
    reader=package/'patched/PacketReader.java'
    expected_source=manifest['files']['src/main/java/cic/cs/unb/ca/jnetpcap/PacketReader.java']['patched_normalized_sha256']
    source=reader.read_text(encoding='utf-8-sig')
    if hashlib.sha256(source.encode('utf-8')).hexdigest()!=expected_source:raise ValueError('Reader source changed')
    tracked[reader]=sha(reader)
    patched=out/'PacketReader.java';patched.write_text(patch_reader(source),encoding='utf-8')
    classes=out/'classes';classes.mkdir()
    javac=Path(home)/'bin/javac.exe'
    v=subprocess.run([str(javac),'-version'],capture_output=True,text=True,check=True)
    if 'javac 1.8.' not in v.stdout+v.stderr:raise ValueError('JDK 8 javac required')
    compilelog=out/'compile.log'
    with compilelog.open('w',encoding='utf-8') as log:
        compiled=subprocess.run([str(javac),'-encoding','UTF-8','-source','8','-target','8','-cp',os.pathsep.join(map(str,jars)),'-d',str(classes),str(patched)],stdout=log,stderr=subprocess.STDOUT)
    if compiled.returncode:raise RuntimeError('Compilation failed; send '+str(compilelog))
    replacements={f.relative_to(classes).as_posix():f for f in classes.rglob('*.class')}
    if 'cic/cs/unb/ca/jnetpcap/PacketReader.class' not in replacements:raise ValueError('Compiled reader missing')
    candidate=out/'CICFlowMeter-v8-protocol-guard.jar'
    with zipfile.ZipFile(original_candidate) as original,zipfile.ZipFile(candidate,'x',zipfile.ZIP_DEFLATED) as z:
        if original.testzip() is not None:raise ValueError('Invalid source JAR')
        if any(n.upper().startswith('META-INF/') and n.upper().endswith(('.SF','.RSA','.DSA')) for n in original.namelist()):raise ValueError('Signed JAR')
        for item in original.infolist():
            if item.filename not in replacements:z.writestr(item,original.read(item.filename))
        for name,path in replacements.items():z.write(path,name)
    jars=[candidate,*jars[1:]];tracked[candidate]=sha(candidate)

    bundle_files=[(provenance_path,'original/experiment_manifest.json'),(extraction_path,'original/extraction_report.json')]
    bundle_files.extend([(patched,patched.name),(compilelog,compilelog.name)])
    monday=[];compare_regression.FROZEN_JAR_SHA=sha(candidate)
    for task in manifest['tasks']:
        name=task['name'];log=out/(name+'_export.log');csv=out/'flows'/name/(task['pcap']+'_Flow.csv')
        cap=package/'fixtures'/task['pcap'];verify(cap,manifest['fixture_sha256'][task['pcap']]);tracked[cap]=sha(cap)
        print('Monday fixture:',name,flush=True)
        exit_code=export(java,jars,lib,cap,csv.parent,log)
        refs_path=package/'fixtures'/task['references'];verify(refs_path,manifest['fixture_sha256'][task['references']])
        refs=json.loads(refs_path.read_text(encoding='utf-8'));status={'task':name,'reference_flows':len(refs),'export_exit_code':exit_code}
        if not log.is_file() or not csv.is_file():
            status.update(status='missing_previous_output',valid_result=False)
        else:
            warning=markers(log);status['log_markers']=warning
            tracked[log]=sha(log);tracked[csv]=sha(csv)
            bundle_files.extend([(log,'monday/'+log.name),(csv,'monday/flows/'+name+'/'+csv.name)])
            if blocked(warning) or exit_code:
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
    # Reproduce the exact three ICMP cases, without surrounding context.
    padding=package/'fixtures/padding_context.pcap'
    verify(padding,manifest['fixture_sha256']['padding_context.pcap'])
    probe=out/'icmp_quoted_udp.pcap';probe_times=extract_icmp_probe(padding,probe)
    probe_log=out/'icmp_probe_export.log';probe_dest=out/'icmp_probe'
    code=export(java,jars,lib,probe,probe_dest,probe_log)
    probe_csv=probe_dest/(probe.name+'_Flow.csv')
    warning=markers(probe_log);transport_rows=None;total_rows=None
    if probe_csv.is_file():
        with probe_csv.open(encoding='utf-8-sig',newline='') as h:
            reader=csv.DictReader(h)
            if not reader.fieldnames or 'Protocol' not in reader.fieldnames:raise ValueError('Malformed ICMP probe CSV')
            rows=list(reader);total_rows=len(rows)
            transport_rows=sum(int(r['Protocol']) in (6,17) for r in rows)
    probe_result={'export_exit_code':code,'packet_count':3,'packet_times_us':probe_times,
        'log_markers':warning,'exported_rows':total_rows,'tcp_udp_rows':transport_rows,
        'passed':code==0 and not blocked(warning) and transport_rows==0,
        'scope':'Quoted UDP headers must not create TCP/UDP flow rows; ICMP detection is not evaluated.'}
    bundle_files.append((probe_log,probe_log.name))
    if probe_csv.is_file():bundle_files.append((probe_csv,'icmp_probe/'+probe_csv.name))
    print('Three-packet ICMP probe:',probe_result['passed'],flush=True)
    for path,expected in tracked.items():verify(path,expected)
    report={'status':'protocol_guard_experiment_complete','candidate_jar_sha256':sha(candidate),
        'parent_jar_sha256':provenance['candidate_jar_sha256'],
        'reader_profile':'v8_outer_protocol_guard','csv_metadata_version':'payload_candidate_v8',
        'metadata_note':'BasicFlow is unchanged; distinguish this experiment by candidate JAR hash and reader profile.',
        'source_audit':str(audit),'icmp_quoted_udp_probe':probe_result,'monday_tasks':monday,'tuesday_examples':tuesday,
        'tuesday_core_matches':sum(r['passed'] for r in tuesday),'tuesday_total_examples':len(tuesday),
        'full_exporter_compatibility_established':False,'fragment_semantics_validated':False,
        'model_inference_performed':False,'full_capture_scanned':False,'candidate_rebuilt':True,
        'original_artifacts_modified':False,
        'limitations':['Monday tasks with unsupported packets are blocked, not passes.',
        'Unmatched Monday reference flows remain failures; do not ignore them.',
        'Tuesday tests selected bounded examples and core fields, not all 75 features or complete graphs.',
        'Candidate remains experimental; no live deployment approval.']}
    summary=out/'protocol_guard_report.json';summary.write_text(json.dumps(report,indent=2),encoding='utf-8');bundle_files.append((summary,summary.name))
    script=Path(__file__).resolve();bundle_files.append((script,script.name))
    zip_path=out/'v8_protocol_guard_results.zip'
    with zipfile.ZipFile(zip_path,'x',zipfile.ZIP_DEFLATED) as z:
        for path,name in bundle_files:z.write(path,name)
    print('\nDIAGNOSTICS COMPLETE — compatibility remains unapproved')
    print('Tuesday core matches:',report['tuesday_core_matches'],'/',len(tuesday))
    print('Upload:',zip_path)

EXPECTED_CODE = {'payload_probe.py': 'f293f68a9ea9af27891f6857ddb6735f3f830cc1c1ae36dc89c14564400b5c27', 'tuesday_fixtures.py': '727a5a145a9ee5d01c3673fa9b01608b935721a2d3ce72871d9419f1c5a95b11', 'compare_regression.py': 'a19c924f707f6cea0e0340f6681a7d78aef5138b1ce53f6b2b7ac2dfe3d45b1d', 'packet_audit_support.py': '4bcb1e686f7943085e446b8aacb770e292e7c9317e1866bf6bab886e736ea369', 'verify_long.py': 'db22bac7b9643a1a6dabdfc921221f852b971a85474455b257098847d84ce19c', 'check_model_features.py': '68185c69fc744dca566e0cc24c2a661c179d0731e05b333fea50f999c0cea0d9', 'context_experiment.py': 'f274c7717304a3982c9813a307ef58224c2128e7b5151917aa4b3188921e6c3a', 'manifest.json': 'aa9fba2078f16a8d8509efd14f0afe3718f4176f09470acc5a0b57bc61916e40'}
if __name__=='__main__':
    try:main()
    except Exception as e:print('PROTOCOL GUARD STOPPED:',e,file=sys.stderr);sys.exit(1)

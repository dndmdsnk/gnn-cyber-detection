"""Build isolated V7 and run 127 development regressions on bundled small PCAPs.

Uses the existing JDK 8/native dependencies. No full Monday scan, network downloads,
model inference, preprocessing changes or modifications to existing V6 artifacts.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path
from install_patch import install, HERE
import compare_regression
from check_model_features import EXPECTED_PREPROCESSOR_SHA256

V6_SHA='b14ee797f304bd8cbdcb72a846efe8dec7349cdff9f52cf740e10203d2c7cc79'


def sha(path):
    with path.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()


def run_logged(command,cwd,logpath):
    with logpath.open('w',encoding='utf-8') as log:
        proc=subprocess.Popen([str(v) for v in command],cwd=cwd,stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace')
        for line in proc.stdout:
            print(line,end='',flush=True);log.write(line)
        if proc.wait():raise RuntimeError(f'Command failed; see {logpath}')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
    parser.add_argument('--v6-dir',type=Path,default=Path('artifacts/exporter_audit/legacy_candidate_v6_20261129_153921_252698'))
    args=parser.parse_args();root=args.project_root.resolve()
    v6=args.v6_dir if args.v6_dir.is_absolute() else root/args.v6_dir
    oldjar=v6/'CICFlowMeter-legacy-candidate.jar'
    if sha(oldjar)!=V6_SHA:raise ValueError('Existing frozen V6 JAR hash differs')
    configpath=root/'artifacts/preprocessing/numeric_preprocessor.json'
    if sha(configpath)!=EXPECTED_PREPROCESSOR_SHA256:raise ValueError('Frozen preprocessor hash differs')
    config=json.loads(configpath.read_text(encoding='utf-8'))
    if os.name!='nt':raise RuntimeError('Run this native exporter experiment on Windows')
    home=os.environ.get('JAVA_HOME')
    if not home:raise RuntimeError('JAVA_HOME is not set; open your JDK 8 session')
    java=Path(home)/'bin/java.exe';javac=Path(home)/'bin/javac.exe'
    runtime=v6/'runtime/CICFlowMeter-4.0'
    for f in (java,javac,runtime/'lib/native/jnetpcap.dll'):
        if not f.is_file():raise FileNotFoundError(f)
    version=subprocess.run([str(javac),'-version'],capture_output=True,text=True,check=True)
    versiontext=(version.stdout+version.stderr).strip()
    if 'javac 1.8.' not in versiontext:raise ValueError(f'Expected JDK 8; found {versiontext}')
    frozen=json.loads((HERE/'frozen_environment.json').read_text())
    runtime_inputs={oldjar:V6_SHA,runtime/'lib/native/jnetpcap.dll':frozen['native_jnetpcap_sha256']}
    for name,expected in frozen['runtime_jar_hashes'].items():
        if name!='CICFlowMeter-legacy-candidate.jar':runtime_inputs[runtime/'lib'/name]=expected
    for path,expected in runtime_inputs.items():
        if sha(path)!=expected:raise ValueError(f'Frozen runtime hash differs: {path}')
    manifest=json.loads((HERE/'manifest.json').read_text(encoding='utf-8'))
    for name,expected in manifest['fixture_sha256'].items():
        if sha(HERE/'fixtures'/name)!=expected:raise ValueError(f'Fixture hash differs: {name}')
    work=root/'artifacts/exporter_audit'/('legacy_candidate_v7_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    work.mkdir(parents=True,exist_ok=False);print(f'Experiment directory: {work}',flush=True)
    source=install(root/'tools/CICFlowMeter-first-packet',work/'source')
    target_runtime=work/'runtime/CICFlowMeter-4.0'
    shutil.copytree(runtime,target_runtime,ignore=shutil.ignore_patterns('logs','*.log'))
    dependencies=[p for p in sorted((target_runtime/'lib').glob('*.jar')) if p.name!='CICFlowMeter-4.0.jar']
    classes=work/'classes';classes.mkdir()
    run_logged([javac,'-encoding','UTF-8','-source','8','-target','8','-classpath',
                os.pathsep.join(map(str,[oldjar,*dependencies])),'-d',classes,
                *[source/n for n in manifest['files']]],work,work/'compile.log')
    replacements={f.relative_to(classes).as_posix():f for f in classes.rglob('*.class')}
    for name in ('BasicFlow','FlowGenerator','PacketReader'):
        if f'cic/cs/unb/ca/jnetpcap/{name}.class' not in replacements:raise ValueError(f'Missing compiled class {name}')
    candidate=work/'CICFlowMeter-legacy-candidate.jar'
    with zipfile.ZipFile(oldjar) as old,zipfile.ZipFile(candidate,'x',zipfile.ZIP_DEFLATED) as new:
        if old.testzip() is not None:raise ValueError('V6 JAR integrity check failed')
        if any(n.upper().startswith('META-INF/') and n.upper().endswith(('.SF','.RSA','.DSA')) for n in old.namelist()):
            raise ValueError('Refusing to modify signed JAR')
        for item in old.infolist():
            if item.filename not in replacements:new.writestr(item,old.read(item.filename))
        for name,path in replacements.items():new.write(path,name)
    with zipfile.ZipFile(candidate) as z:
        if z.testzip() is not None:raise ValueError('V7 JAR integrity check failed')
    candidate_sha=sha(candidate);compare_regression.FROZEN_JAR_SHA=candidate_sha
    jars=[candidate,*dependencies];classpath=os.pathsep.join(map(str,jars))
    provenance={'profile':'legacy_candidate_v7','parent_v6_sha256':V6_SHA,'candidate_jar_sha256':candidate_sha,
        'javac':versiontext,'preprocessor_sha256':EXPECTED_PREPROCESSOR_SHA256,
        'runtime_jar_hashes':{p.name:sha(p) for p in jars},'native_jnetpcap_sha256':sha(target_runtime/'lib/native/jnetpcap.dll'),
        'fixture_sha256':manifest['fixture_sha256'],'patched_files':manifest['files'],
        'validation_type':'development_regression','independent_validation':False,
        'reason':'The full Monday V6 audit exposed UDP padding differences; this candidate changes only IPv4 UDP payload length and the profile marker.',
        'existing_v6_modified':False,'preprocessing_refitted':False,'model_inference_performed':False}
    (work/'experiment_manifest.json').write_text(json.dumps(provenance,indent=2),encoding='utf-8')
    all_results=[];bundle_files=[work/'experiment_manifest.json',work/'compile.log']
    for task in manifest['tasks']:
        name=task['name'];out=work/'flows'/name;out.mkdir(parents=True)
        cap=HERE/'fixtures'/task['pcap'];log=work/(name+'_export.log')
        run_logged([java,'-Xmx512m',f'-Djava.library.path={target_runtime / "lib/native"}',
                    '-cp',classpath,'cic.cs.unb.ca.ifm.Cmd',cap,out],work,log)
        if 'LEGACY_CONTEXT_MISSING' in log.read_text(encoding='utf-8'):raise ValueError(f'Missing UDP context in {name}')
        csv=out/(cap.name+'_Flow.csv');refs=json.loads((HERE/'fixtures'/task['references']).read_text(encoding='utf-8'))
        comparison=compare_regression.compare(csv,refs,config)
        comparison.update(profile='legacy_candidate_v7',native_csv_sha256=sha(csv),fixture_sha256=sha(cap))
        reportpath=work/(name+'_comparison.json');reportpath.write_text(json.dumps(comparison,indent=2),encoding='utf-8')
        all_results.append({'task':name,'reference_flows':len(refs),'summary':comparison['summary'],
                            'exact_75_feature_matches':sum(r.get('exactly_equal_float32_features')==75 for r in comparison['records'])})
        bundle_files.extend((log,csv,reportpath))
    if sha(oldjar)!=V6_SHA or sha(candidate)!=candidate_sha or sha(configpath)!=EXPECTED_PREPROCESSOR_SHA256:
        raise ValueError('Existing V6, new V7 or frozen preprocessor changed during experiment')
    for path,expected in runtime_inputs.items():
        if sha(path)!=expected:raise ValueError(f'Frozen input changed: {path}')
    total=sum(r['reference_flows'] for r in all_results);exact=sum(r['exact_75_feature_matches'] for r in all_results)
    summary={'status':'development_regression_complete','reference_flows':total,'exact_75_feature_matches':exact,
        'all_reference_features_exact':exact==total,
        'tasks':all_results,'candidate_jar_sha256':candidate_sha,'independent_validation':False,
        'full_exporter_compatibility_established':False,'model_inference_performed':False}
    summarypath=work/'regression_summary.json';summarypath.write_text(json.dumps(summary,indent=2),encoding='utf-8');bundle_files.append(summarypath)
    bundle=work/'candidate_v7_results.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        for f in bundle_files:z.write(f,f.relative_to(work))
        for f in sorted((HERE/'fixtures').iterdir()):z.write(f,Path('fixtures')/f.name)
        z.write(HERE/'changes_from_v6.diff','changes_from_v6.diff')
    print('\nV7 DEVELOPMENT REGRESSION COMPLETE — not independent or full compatibility approval')
    print(json.dumps(summary,indent=2));print(f'Upload this ZIP: {bundle}')


if __name__=='__main__':
    try:main()
    except Exception as e:
        print(f'\nEXPERIMENT STOPPED: {e}',file=sys.stderr);raise SystemExit(1)

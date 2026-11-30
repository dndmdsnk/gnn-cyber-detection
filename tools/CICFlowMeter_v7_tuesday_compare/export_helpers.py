"""Export the full verified Tuesday capture with frozen V7; inspect CSV structure.
No model inference, training, input editing, filtering, cleaning or refitting.
This is not a full feature-compatibility comparison with the published CSV.
"""
import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from collections import Counter,deque
from datetime import datetime
from decimal import Decimal,InvalidOperation
from pathlib import Path

HERE=Path(__file__).resolve().parent
PCAP_SHA='6a1477e2a74e19705fb954714d5cc77a2b7e641e15a04f444015bbc9bf014ca2'
V7_SHA='5fdd58df87bee51f7140b5f2cde668a488eaf2dd7536ecf5b27f70b983d04cfb'
PACKETS=11551954


def sha(path):
    with path.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()


def verify_runtime(v7,expected):
    jar=v7/'CICFlowMeter-legacy-candidate.jar';runtime=v7/'runtime/CICFlowMeter-4.0'
    jars=[jar]+[p for p in sorted((runtime/'lib').glob('*.jar')) if p.name!='CICFlowMeter-4.0.jar']
    if sha(jar)!=V7_SHA:raise ValueError('V7 candidate hash differs')
    if {p.name:sha(p) for p in jars}!=expected['runtime_jar_hashes']:raise ValueError('Runtime JAR set/hashes differ')
    native=runtime/'lib/native/jnetpcap.dll'
    if sha(native)!=expected['native_jnetpcap_sha256']:raise ValueError('jNetPcap native DLL differs')
    return runtime,jars


def find_v7(root,explicit):
    if explicit:return explicit if explicit.is_absolute() else root/explicit
    found=[]
    for d in sorted((root/'artifacts/exporter_audit').glob('legacy_candidate_v7_*')):
        p=d/'CICFlowMeter-legacy-candidate.jar'
        if p.is_file() and sha(p)==V7_SHA:found.append(d)
    if len(found)!=1:raise ValueError(f'Found {len(found)} reviewed V7 builds; provide --v7-dir. Matches: {[str(d) for d in found]}')
    return found[0]


def integer(text):
    x=Decimal(text)
    if not x.is_finite() or x!=x.to_integral_value():raise ValueError('Not a finite integer')
    return int(x)


def inspect_csv(path,expected_columns):
    initial=path.stat();counts=Counter();protocols=Counter();versions=Counter();examples=[]
    first,last=None,None
    with path.open(encoding='utf-8-sig',newline='') as h:
        reader=csv.reader(h);headers=next(reader,None)
        if headers!=expected_columns or len(set(headers))!=95:raise ValueError('Unexpected CSV header or duplicate columns')
        idx={name:i for i,name in enumerate(headers)}
        for record,row in enumerate(reader,1):
            if not row or not any(v.strip() for v in row):counts['empty_records']+=1;continue
            counts['nonempty_data_rows']+=1
            if len(row)!=len(headers):
                counts['malformed_records']+=1
                if len(examples)<20:examples.append({'record':record,'issue':'wrong_column_count','columns':len(row)})
                continue
            version=row[idx['Export Metadata Version']];versions[version]+=1
            protocols[row[idx['Protocol']]]+=1
            if version!='legacy_candidate_v7':counts['unexpected_metadata_version_rows']+=1
            issues=[]
            try:
                start=integer(row[idx['Export Flow Start Unix Us']]);end=integer(row[idx['Export Flow Last Seen Unix Us']])
                first=start if first is None else min(first,start);last=end if last is None else max(last,end)
                if end<start:counts['end_before_start_rows']+=1;issues.append('end_before_start')
            except (ValueError,InvalidOperation):
                start=end=None;counts['invalid_epoch_metadata_rows']+=1;issues.append('invalid_epoch')
            try:
                duration=integer(row[idx['Flow Duration']])
                if duration<0:counts['negative_duration_rows']+=1;issues.append('negative_duration')
                if start is not None and end-start!=duration:
                    counts['duration_vs_metadata_difference_rows']+=1;issues.append('duration_vs_metadata_difference')
            except (ValueError,InvalidOperation):counts['invalid_duration_rows']+=1;issues.append('invalid_duration')
            if issues and len(examples)<20:examples.append({'record':record,'issues':issues})
            if counts['nonempty_data_rows']%100000==0:print(f'CSV inspection: {counts["nonempty_data_rows"]:,} rows...',flush=True)
    final=path.stat()
    if (initial.st_size,initial.st_mtime_ns)!=(final.st_size,final.st_mtime_ns):raise ValueError('CSV changed during inspection')
    if counts['nonempty_data_rows']==0:raise ValueError('CSV has no data records')
    for name in ['empty_records','malformed_records','unexpected_metadata_version_rows','invalid_epoch_metadata_rows',
                 'negative_duration_rows','invalid_duration_rows','end_before_start_rows','duration_vs_metadata_difference_rows']:
        counts.setdefault(name,0)
    return {'status':'structure_inspection_complete','input_csv':str(path),'input_csv_sha256':sha(path),
        'column_count':len(headers),'counts':dict(counts),'protocol_counts':dict(protocols),'metadata_versions':dict(versions),
        'minimum_flow_start_unix_us':first,'maximum_flow_last_seen_unix_us':last,'first_20_issue_examples':examples,
        'rows_removed':0,'input_modified':False,'model_inference_performed':False,
        'reference_feature_comparison_performed':False,'full_exporter_compatibility_established':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
    parser.add_argument('--v7-dir',type=Path)
    args=parser.parse_args();root=args.project_root.resolve()
    if os.name!='nt':raise RuntimeError('Run this native export on Windows with your JDK 8 session')
    v7=find_v7(root,args.v7_dir);expected=json.loads((HERE/'frozen_environment.json').read_text())
    runtime,jars=verify_runtime(v7,expected)
    home=os.environ.get('JAVA_HOME')
    if not home:raise RuntimeError('JAVA_HOME is not set')
    java=Path(home)/'bin/java.exe'
    version=subprocess.run([str(java),'-version'],capture_output=True,text=True,check=True)
    versiontext=(version.stdout+version.stderr).strip()
    if 'version "1.8.' not in versiontext:raise ValueError('Use the configured Java 8 runtime')
    pcap=root/'data/raw/cicids2017/pcap/Tuesday-WorkingHours_compat.pcap'
    before=pcap.stat();print('Verifying the full Tuesday PCAP SHA-256...',flush=True)
    if sha(pcap)!=PCAP_SHA:raise ValueError('Tuesday compatibility capture hash differs')
    after_hash=pcap.stat()
    if (before.st_size,before.st_mtime_ns)!=(after_hash.st_size,after_hash.st_mtime_ns):raise ValueError('PCAP changed during verification')
    if shutil.disk_usage(root).free<2*1024**3:raise ValueError('At least 2 GiB free space required for CSV and logs')
    work=root/'artifacts/exporter_audit'/('v7_full_tuesday_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    work.mkdir(parents=True,exist_ok=False);flows=work/'flows';flows.mkdir()
    print(f'Output directory: {work}',flush=True)
    print('Exporting all Tuesday packets with frozen V7 (Java heap limit: 2048 MiB)...',flush=True)
    manifest={'profile':'legacy_candidate_v7','frozen_v7_directory':str(v7),'candidate_jar_sha256':V7_SHA,
        'source_pcap':str(pcap),'source_pcap_sha256':PCAP_SHA,'expected_source_packets':PACKETS,
        'runtime_jar_hashes':expected['runtime_jar_hashes'],'native_jnetpcap_sha256':expected['native_jnetpcap_sha256'],
        'java_version':versiontext,'java_heap_max_mib':2048,'exporter_rebuilt':False,'existing_artifacts_modified':False,
        'model_inference_performed':False,'preprocessing_refitted':False,
        'known_capture_fragment_packets':None,'fragment_policy':'Whole capture supplied unchanged. Fragmented-flow behavior is not yet validated; no fragment removal or selected-fixture exception used.',
        'purpose':'Obtain full native CSV for subsequent streaming original-reference comparison; export and structure inspection are not compatibility approval.'}
    (work/'export_manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    logpath=work/'export.log';tail=deque(maxlen=80);stats=None;missing_context=0;lines=0;t0=time.monotonic();last=t0
    command=[str(java),'-Xmx2048m',f'-Djava.library.path={runtime / "lib/native"}','-cp',os.pathsep.join(map(str,jars)),
             'cic.cs.unb.ca.ifm.Cmd',str(pcap),str(flows)]
    with logpath.open('w',encoding='utf-8') as log:
        proc=subprocess.Popen(command,cwd=work,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
            text=True,encoding='utf-8',errors='replace')
        for line in proc.stdout:
            log.write(line);tail.append(line);lines+=1
            if 'LEGACY_CONTEXT_MISSING' in line:missing_context+=1
            match=re.search(r'Packet stats: Total=(\d+),Valid=(\d+),Discarded=(\d+)',line)
            if match:stats=dict(zip(['total','valid','discarded'],map(int,match.groups())))
            now=time.monotonic()
            if now-last>=15 or 'Packet stats:' in line or 'is done.' in line:
                print(f'[{int(now-t0)}s] {line.strip()}',flush=True);last=now
        code=proc.wait()
    (work/'export_log_tail.txt').write_text(''.join(tail),encoding='utf-8')
    endstat=pcap.stat();verify_runtime(v7,expected)
    source_unchanged=(before.st_size,before.st_mtime_ns)==(endstat.st_size,endstat.st_mtime_ns)
    manifest.update(exit_code=code,elapsed_seconds=round(time.monotonic()-t0,3),packet_statistics=stats,
                    source_stat_unchanged=source_unchanged,missing_context_log_lines=missing_context,
                    export_log_sha256=sha(logpath))
    (work/'export_manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    if code!=0:raise RuntimeError(f'Exporter exit code {code}; send {work / "export_log_tail.txt"}')
    if not source_unchanged:raise ValueError('Source capture changed during export')
    if not stats or stats['total']!=PACKETS or stats['valid']+stats['discarded']!=stats['total']:
        raise ValueError('Exporter packet totals differ from the verified full capture')
    csvpath=flows/(pcap.name+'_Flow.csv')
    report=inspect_csv(csvpath,json.loads((HERE/'expected_columns.json').read_text()))
    report['missing_context_log_lines']=missing_context
    reportpath=work/'full_tuesday_inspection.json';reportpath.write_text(json.dumps(report,indent=2),encoding='utf-8')
    bundle=work/'v7_full_tuesday_summary.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        for p in [work/'export_manifest.json',reportpath,work/'export_log_tail.txt']:z.write(p,p.name)
    print('\nFULL TUESDAY EXPORT AND INSPECTION COMPLETE — feature compatibility not yet assessed')
    print(json.dumps(report['counts'],indent=2));print(f'Keep full CSV locally: {csvpath}')
    print(f'Export summary saved: {bundle}')
    if missing_context or report['counts']['malformed_records'] or report['counts']['unexpected_metadata_version_rows']:
        raise ValueError(f'Inspection issues found. Send {bundle}')
    return work


if __name__=='__main__':
    try:main()
    except Exception as e:
        print(f'\nEXPORT STOPPED: {e}',file=sys.stderr);raise SystemExit(1)

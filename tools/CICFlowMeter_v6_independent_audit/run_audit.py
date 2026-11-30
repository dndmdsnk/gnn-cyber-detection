"""Frozen-V6 audit on 48 previously unused Monday endpoint pairs.

No Java compilation, exporter edits, model inference, refitting or retraining.
This is an engineering compatibility check, not an independent ML test set.
"""
import argparse
import csv
import hashlib
import ipaddress
import json
import math
import os
import struct
import subprocess
import sys
import zipfile
import shutil
from fragment_guard import load_guard
from collections import Counter
from datetime import datetime
from pathlib import Path
from packet_audit_support import decode, MAGIC, PCAP_SHA, CSV_SHA, CORE_FIELDS, integer, digest_file
from check_model_features import transform, EXPECTED_PREPROCESSOR_SHA256
from verify_long import ALIASES
from context_experiment import number_equal

HERE = Path(__file__).resolve().parent
FROZEN_JAR_SHA = 'b14ee797f304bd8cbdcb72a846efe8dec7349cdff9f52cf740e10203d2c7cc79'
DURATIONS = ['under_1_second', '1_to_under_60_seconds', '60_to_120_seconds']
SEED = 'monday-frozen-v6-validation-v1'


def key(protocol, pair):
    return (int(protocol), *sorted(((pair[0], int(pair[1])), (pair[2], int(pair[3])))))


def select_references(path, exclusions):
    if digest_file(path) != CSV_SHA:
        raise ValueError('Original Monday CSV hash differs from the verified reference')
    excluded = {key(r['protocol'],r['endpoints']) for r in exclusions}
    groups = [(p,d) for p in (6,17) for d in DURATIONS]
    pools = {g:{} for g in groups}
    counts = Counter()
    with path.open(encoding='utf-8-sig',newline='') as handle:
        reader=csv.reader(handle);headers=[h.strip() for h in next(reader)]
        required=['Protocol','Source IP','Source Port','Destination IP','Destination Port']+CORE_FIELDS
        for name in required:
            if headers.count(name)!=1:
                raise ValueError(f'Missing or ambiguous identity column: {name}')
        idx={n:headers.index(n) for n in required}
        for n,values in enumerate(reader,1):
            counts['original_records']+=1
            if len(values)!=len(headers):
                raise ValueError(f'Malformed original CSV record {n}')
            try:
                protocol=integer(values[idx['Protocol']])
                if protocol not in (6,17):continue
                pair=[str(ipaddress.IPv4Address(values[idx['Source IP']].strip())),integer(values[idx['Source Port']]),
                      str(ipaddress.IPv4Address(values[idx['Destination IP']].strip())),integer(values[idx['Destination Port']])]
                core=[integer(values[idx[k]]) for k in CORE_FIELDS]
            except (ValueError,ArithmeticError):
                counts['invalid_core_or_endpoints']+=1;continue
            if not (0<=core[0]<=120000000 and core[1]>0 and core[2]>=0 and core[1]+core[2]>1 and
                    core[3]>=0 and core[4]>=0 and pair[0]!=pair[2] and 0<=pair[1]<=65535 and 0<=pair[3]<=65535):
                counts['ineligible_core']+=1;continue
            pairkey=key(protocol,pair)
            if pairkey in excluded:
                counts['previously_used_endpoint_records_excluded']+=1;continue
            duration=DURATIONS[0] if core[0]<1000000 else DURATIONS[1] if core[0]<60000000 else DURATIONS[2]
            group=(protocol,duration);pool=pools[group]
            counts[f'eligible_{protocol}_{duration}']+=1
            rank=hashlib.sha256(f'{SEED}:{n}'.encode()).hexdigest()
            if pairkey in pool and pool[pairkey]['selection_hash']<=rank:continue
            if pairkey not in pool and len(pool)>=32 and rank>=max(r['selection_hash'] for r in pool.values()):continue
            pool[pairkey]={'original_record':n,'protocol':protocol,'endpoints':pair,'duration_group':duration,
                          'selection_hash':rank,'core_values':dict(zip(CORE_FIELDS,core)),
                          'fields':[{'column_position':i+1,'column_name':name,'original_value':v.strip()}
                                    for i,(name,v) in enumerate(zip(headers,values))]}
            if len(pool)>32:del pool[max(pool,key=lambda k:pool[k]['selection_hash'])]
    selected,used=[],set()
    for group in groups:
        chosen=0
        for r in sorted(pools[group].values(),key=lambda r:r['selection_hash']):
            k=key(r['protocol'],r['endpoints'])
            if k in used:continue
            used.add(k);selected.append(r);chosen+=1
            if chosen==8:break
        if chosen!=8:raise ValueError(f'Could not select eight distinct new endpoint pairs for {group}')
    return selected,dict(counts)


def extract(source,output,references,enforce_hash=True,fragment_guard=None):
    lookup,addresses=set(),set()
    for r in references:
        a,ap,b,bp=r['endpoints'];proto=r['protocol']
        a,b=ipaddress.IPv4Address(a).packed,ipaddress.IPv4Address(b).packed
        lookup.update(((a,ap,b,bp,proto),(b,bp,a,ap,proto)));addresses.update(((a,b),(b,a)))
    counts,digest=Counter(),hashlib.sha256()
    previous,last_written=None,0
    before=source.stat()
    with source.open('rb') as handle,output.open('xb') as out:
        header=handle.read(24)
        if len(header)!=24 or header[:4] not in MAGIC:raise ValueError('Use classic compatibility PCAP')
        order,resolution=MAGIC[header[:4]]
        major,minor,_,_,snaplen,link=struct.unpack(order+'HHIIII',header[4:])
        if (major,minor)!=(2,4) or link&0xffff!=1:raise ValueError('Expected Ethernet PCAP v2.4')
        digest.update(header);out.write(header)
        while True:
            rh=handle.read(16)
            if not rh:break
            if len(rh)!=16:raise ValueError('Truncated PCAP record header')
            sec,fraction,size,wire=struct.unpack(order+'IIII',rh)
            if size>min(snaplen,wire,16*1024*1024) or fraction>=resolution:raise ValueError('Invalid PCAP record')
            packet=handle.read(size)
            if len(packet)!=size:raise ValueError('Truncated packet')
            digest.update(rh);digest.update(packet);counts['scanned_packets']+=1
            frame=counts['scanned_packets']
            if frame%1000000==0:print(f'Fixture extraction: {frame:,} packets scanned...',flush=True)
            if fragment_guard is not None and fragment_guard.consume_if_fragment(frame,rh,packet):
                counts['reviewed_unrelated_fragment_packets']+=1
                continue
            data,category=decode(packet,addresses);counts[category]+=1
            if data is None:continue
            a,ap,b,bp,proto,hlen,payload=data
            if proto==6:previous=(frame,rh,packet)
            if (a,ap,b,bp,proto) not in lookup:continue
            if proto==17:
                if previous is None:raise ValueError('Selected UDP packet has no preceding IPv4 TCP context')
                if previous[0]>last_written:
                    out.write(previous[1]);out.write(previous[2]);last_written=previous[0]
                    counts['additional_context_tcp_packets']+=1
            if frame<=last_written:raise ValueError('Duplicate/reordered selected packet')
            out.write(rh);out.write(packet);last_written=frame
            counts['selected_tcp_packets' if proto==6 else 'selected_udp_packets']+=1
            if out.tell()>64*1024*1024:raise ValueError('Fixture exceeded 64 MiB; inspect sample scope')
    after=source.stat()
    if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):raise ValueError('Input changed during scan')
    if enforce_hash and digest.hexdigest()!=PCAP_SHA:raise ValueError('Full source PCAP hash differs')
    if fragment_guard is not None:fragment_guard.finish()
    return {'status':'extraction_complete','source_sha256':digest.hexdigest(),'fixture_sha256':digest_file(output),
            'counts':dict(counts),'packet_bytes_modified':False,'packet_order_preserved':True,
            'scope':'All packets for 48 selected TCP/UDP endpoint pairs, plus preceding IPv4 TCP context for selected UDP packets. Not a complete graph window.'}


def signature(row,candidate=False):
    alias=lambda n:ALIASES.get(n,n) if candidate else n
    return (integer(row['Protocol']),row[alias('Source IP')].strip(),integer(row[alias('Source Port')]),
            row[alias('Destination IP')].strip(),integer(row[alias('Destination Port')]),
            *(integer(row[alias(k)]) for k in CORE_FIELDS))


def compare(path,references,config):
    desired={};matches={};counts=Counter()
    for ref in references:
        original={f['column_name']:f['original_value'] for f in ref['fields']}
        sig=signature(original);desired[sig]=ref['original_record'];matches[ref['original_record']]=[]
    with path.open(encoding='utf-8-sig',newline='') as h:
        reader=csv.DictReader(h)
        if not reader.fieldnames or len(reader.fieldnames)!=95 or len(set(reader.fieldnames))!=95:
            raise ValueError('Expected 95 unique native-export columns')
        for row in reader:
            counts['native_csv_rows']+=1
            if None in row or None in row.values() or row['Export Metadata Version']!='legacy_candidate_v6':
                raise ValueError('Malformed candidate row or wrong profile')
            try:sig=signature(row,True)
            except (ValueError,ArithmeticError):
                counts['rows_with_invalid_matching_fields']+=1;continue
            n=desired.get(sig)
            if n is not None:matches[n].append(row)
    results,summary,groups=[],Counter(),{}
    for ref in references:
        n=ref['original_record'];hits=matches[n]
        result={'original_record':n,'protocol':ref['protocol'],'duration_group':ref['duration_group'],
                'endpoints':ref['endpoints'],'matching_segments':len(hits)}
        if len(hits)!=1:
            result['status']='unmatched' if not hits else 'ambiguous'
            result['candidate_start_end_us']=[{k:r[k] for k in ('Export Flow Start Unix Us','Export Flow Last Seen Unix Us')} for r in hits[:5]]
        else:
            row=hits[0];original={f['column_name']:f['original_value'] for f in ref['fields']}
            raw_checks=[]
            for f in ref['fields']:
                name=f['column_name']
                if name in {'Flow ID','Timestamp','Label','Source IP','Destination IP'}:continue
                v=row[ALIASES.get(name,name)]
                raw_checks.append({'field':name,'original_column_position':f['column_position'],
                                   'original':f['original_value'],'candidate':v,'matches':number_equal(f['original_value'],v)})
            a,b=transform(original,config),transform(row,config,True)
            differences=[{'feature':name,'original_transformed':x,'candidate_transformed':y,'absolute_difference':abs(x-y)}
                for name,x,y in zip(config['output_features'],a,b) if not math.isclose(x,y,rel_tol=1e-6,abs_tol=1e-6)]
            result.update(status='model_features_match' if not differences else 'model_feature_mismatches',
                          feature_count=75,exactly_equal_float32_features=sum(x==y for x,y in zip(a,b)),
                          differences_beyond_tolerance=differences,maximum_absolute_difference=max(abs(x-y) for x,y in zip(a,b)),
                          numeric_mismatches=[r for r in raw_checks if not r['matches']],
                          candidate_start_epoch_us=row['Export Flow Start Unix Us'],
                          candidate_end_epoch_us=row['Export Flow Last Seen Unix Us'])
        summary[result['status']]+=1
        group=f'{ref["protocol"]}_{ref["duration_group"]}';groups.setdefault(group,Counter())[result['status']]+=1
        results.append(result)
        print(f'Record {n} (protocol {ref["protocol"]}): {result["status"]}',flush=True)
    return {'status':'frozen_candidate_audit_complete','candidate_jar_sha256':FROZEN_JAR_SHA,
            'reference_flows':len(references),'summary':dict(summary),'by_protocol_and_duration':{k:dict(v) for k,v in groups.items()},
            'counts':dict(counts),'records':results,'rtol':1e-6,'atol':1e-6,
            'matching_rule':'Unique exact directed endpoints, protocol, duration, forward/backward packet counts and payload-byte totals. Headers and remaining features are excluded from matching. Unmatched and ambiguous cases are not successes.',
            'limitations':['Previously unused endpoint pairs under a frozen candidate, but Monday training data only.',
                           'Deterministic stratified engineering sample, not a statistically representative sample or ML holdout.',
                           'Only uniquely aligned flows can be compared; do not ignore unmatched or ambiguous cases.',
                           'No full capture/window parity, node aggregation, prediction, IPv6 or fragmentation validation.'],
            'preprocessor_sha256':EXPECTED_PREPROCESSOR_SHA256,'preprocessing_refitted':False,
            'exporter_modified':False,'model_inference_performed':False,'full_exporter_compatibility_established':False}


def runtime_paths(v6):
    jar=v6/'CICFlowMeter-legacy-candidate.jar';runtime=v6/'runtime/CICFlowMeter-4.0'
    jars=[jar]+[p for p in sorted((runtime/'lib').glob('*.jar')) if p.name!='CICFlowMeter-4.0.jar']
    return jar,runtime,jars


def verify_environment(v6,expected):
    jar,runtime,jars=runtime_paths(v6)
    if digest_file(jar)!=FROZEN_JAR_SHA:raise ValueError('V6 JAR hash differs from the reviewed native regression build')
    if {p.name:digest_file(p) for p in jars}!=expected['runtime_jar_hashes']:
        raise ValueError('Native runtime JAR set or dependency hashes differ')
    if digest_file(runtime/'lib/native/jnetpcap.dll')!=expected['native_jnetpcap_sha256']:
        raise ValueError('Native jNetPcap DLL hash differs')
    return jar,runtime,jars


def find_v6(root,explicit):
    if explicit is not None:return explicit if explicit.is_absolute() else root/explicit
    matches=[]
    for directory in sorted((root/'artifacts/exporter_audit').glob('legacy_candidate_v6_*')):
        jar=directory/'CICFlowMeter-legacy-candidate.jar'
        if jar.is_file() and digest_file(jar)==FROZEN_JAR_SHA:matches.append(directory)
    if len(matches)!=1:
        raise ValueError(f'Expected one reviewed V6 directory, found {len(matches)}. Use --v6-dir with its exact path. Matches: {[str(p) for p in matches]}')
    return matches[0]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
    parser.add_argument('--v6-dir',type=Path,help='Optional: otherwise find the unique reviewed V6 JAR by SHA-256')
    args=parser.parse_args();root=args.project_root.resolve()
    if os.name!='nt':raise RuntimeError('Run this native audit on Windows')
    expected=json.loads((HERE/'frozen_environment.json').read_text(encoding='utf-8'))
    v6=find_v6(root,args.v6_dir);jar,runtime,jars=verify_environment(v6,expected)
    configpath=root/'artifacts/preprocessing/numeric_preprocessor.json'
    if digest_file(configpath)!=EXPECTED_PREPROCESSOR_SHA256:raise ValueError('Frozen preprocessor hash differs')
    config=json.loads(configpath.read_text(encoding='utf-8'))
    home=os.environ.get('JAVA_HOME')
    if not home:raise RuntimeError('JAVA_HOME is not set; open the configured JDK 8 session')
    java=Path(home)/'bin/java.exe'
    if not java.is_file():raise FileNotFoundError(java)
    version=subprocess.run([str(java),'-version'],capture_output=True,text=True,check=True)
    versiontext=(version.stdout+version.stderr).strip()
    if 'version "1.8.' not in versiontext:raise ValueError(f'Use JDK 8 for the frozen audit: {versiontext}')
    exclusions=json.loads((HERE/'excluded_endpoints.json').read_text(encoding='utf-8'))
    if len(exclusions)!=76 or len({key(r['protocol'],r['endpoints']) for r in exclusions})!=76:
        raise ValueError('Expected 76 distinct previously used endpoint pairs')
    print(f'Using frozen V6: {v6}',flush=True)
    print('Selecting 48 new endpoint pairs (24 TCP, 24 UDP); excluding 76 previous pairs.',flush=True)
    refs,selection=select_references(root/'data/raw/cicids2017/extracted/Monday-WorkingHours.pcap_ISCX.csv',exclusions)
    work=root/'artifacts/exporter_audit'/('v6_independent_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    work.mkdir(parents=True,exist_ok=False);print(f'Audit directory: {work}',flush=True)
    reference_bytes=json.dumps(refs,indent=2).encode('utf-8')
    (work/'selected_references.json').write_bytes(reference_bytes)
    provenance={'profile':'legacy_candidate_v6','frozen_v6_directory':str(v6),'candidate_jar_sha256':FROZEN_JAR_SHA,
        'source_csv_sha256':CSV_SHA,'source_pcap_sha256':PCAP_SHA,'preprocessor_sha256':EXPECTED_PREPROCESSOR_SHA256,
        'selection_seed':SEED,'selection_counts':selection,'previous_endpoint_pairs_excluded':76,
        'selected_references_sha256':hashlib.sha256(reference_bytes).hexdigest(),
        'selection_rule':'Eight unique endpoint pairs per TCP/UDP and duration group using fixed SHA record ranking; exclude all 76 previous reference endpoint pairs. No selection on candidate output or feature agreement.',
        'runtime_jar_hashes':expected['runtime_jar_hashes'],'native_jnetpcap_sha256':expected['native_jnetpcap_sha256'],
        'java_version':versiontext,'exporter_rebuilt':False,'model_inference_performed':False,
        'audit_plan_sha256':digest_file(HERE/'audit_plan.json'),'exclusions_sha256':digest_file(HERE/'excluded_endpoints.json'),
        'limitation':'Fresh exporter engineering sample from Monday training data; not an independent ML test set or representative population sample.'}
    (work/'audit_manifest.json').write_text(json.dumps(provenance,indent=2),encoding='utf-8')
    # Reassess fragment endpoint membership for this new selection. A selected
    # fragmented endpoint is an unsupported outcome, never grounds to reselect.
    try:
        guard=load_guard(HERE/'fragment_evidence',reference_bytes)
    except ValueError as e:
        (work/'audit_stop.json').write_text(json.dumps({'status':'fragment_preflight_stopped','reason':str(e),
            'sample_reselected':False,'native_export_performed':False},indent=2),encoding='utf-8')
        raise
    shutil.copytree(HERE/'fragment_evidence',work/'fragment_evidence')
    pcap=work/'independent_context.pcap'
    extraction=extract(root/'data/raw/cicids2017/pcap/Monday-WorkingHours_compat.pcap',pcap,refs,fragment_guard=guard)
    (work/'extraction_report.json').write_text(json.dumps(extraction,indent=2),encoding='utf-8')
    (work/'fragment_scope_validation.json').write_text(json.dumps(guard.finish(),indent=2),encoding='utf-8')
    flows=work/'flows';flows.mkdir();logpath=work/'export.log'
    command=[str(java),'-Xmx768m',f'-Djava.library.path={runtime / "lib/native"}','-cp',os.pathsep.join(map(str,jars)),
             'cic.cs.unb.ca.ifm.Cmd',str(pcap),str(flows)]
    with logpath.open('w',encoding='utf-8') as log:
        proc=subprocess.Popen(command,cwd=work,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                              text=True,encoding='utf-8',errors='replace')
        for line in proc.stdout:print(line,end='',flush=True);log.write(line)
        if proc.wait():raise RuntimeError(f'Native export failed; see {logpath}')
    if 'LEGACY_CONTEXT_MISSING' in logpath.read_text(encoding='utf-8'):raise RuntimeError('Missing UDP context; see export.log')
    verify_environment(v6,expected)
    if digest_file(configpath)!=EXPECTED_PREPROCESSOR_SHA256:raise ValueError('Preprocessor changed during audit')
    csvpath=flows/(pcap.name+'_Flow.csv');report=compare(csvpath,refs,config)
    report.update(profile='legacy_candidate_v6',native_csv_sha256=digest_file(csvpath),
        sample_reselected=False,previous_endpoint_pairs_excluded=76,
        fragment_scope='Only byte-identical reviewed unrelated UDP fragments omitted; selected fragmented flows remain unsupported.')
    (work/'independent_comparison.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    shutil.copy2(HERE/'audit_plan.json',work/'audit_plan.json')
    shutil.copy2(HERE/'excluded_endpoints.json',work/'excluded_endpoints.json')
    bundle=work/'v6_independent_results.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        files=[work/'selected_references.json',work/'audit_manifest.json',work/'extraction_report.json',
               work/'fragment_scope_validation.json',work/'independent_comparison.json',work/'audit_plan.json',
               work/'excluded_endpoints.json',logpath,csvpath,pcap,*sorted((work/'fragment_evidence').iterdir())]
        for p in files:z.write(p,p.relative_to(work))
    print('\nFROZEN V6 INDEPENDENT AUDIT COMPLETE — inspect every outcome; not full compatibility approval')
    print(json.dumps(report['summary'],indent=2));print(f'Upload this ZIP: {bundle}')


if __name__=='__main__':
    try:main()
    except Exception as e:
        print(f'\nAUDIT STOPPED: {e}',file=sys.stderr);raise SystemExit(1)

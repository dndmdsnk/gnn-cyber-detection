"""Freeze 24 new Tuesday endpoint references before reduced-feature export audit.
No packet scan, export, inference or model changes in this preparation step.
"""
import argparse,csv,hashlib,ipaddress,json,sys,zipfile
from collections import Counter
from pathlib import Path
from datetime import datetime
from decimal import Decimal
HERE=Path(__file__).resolve().parent
EXPECTED_ROWS=445909
DURATIONS=['under_1_second','1_to_under_60_seconds','60_to_120_seconds']
CORE_FIELDS=['Flow Duration','Total Fwd Packets','Total Backward Packets','Total Length of Fwd Packets','Total Length of Bwd Packets']
SEED='reduced-52-tuesday-endpoint-selection-v1'
def digest_file(path):
 with path.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()
def integer(v):
 d=Decimal(v)
 if not d.is_finite() or d!=d.to_integral_value():raise ValueError('Invalid integer')
 return int(d)

EXCLUSIONS_SHA='53175066ce60790bb9ef81aae0b71a8d7937a34f5540b9663ffddfbd5b1cfb32'
def key(protocol, pair):
    return (int(protocol), *sorted(((pair[0], int(pair[1])), (pair[2], int(pair[3])))))

def select_references(path, exclusions):
    before=path.stat()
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
    after=path.stat()
    if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):
        raise ValueError('Reference CSV changed during selection')
    if counts['original_records']!=EXPECTED_ROWS:
        raise ValueError(f'Expected {EXPECTED_ROWS} Tuesday records; found {counts["original_records"]}')
    selected,used=[],set()
    for group in groups:
        chosen=0
        for r in sorted(pools[group].values(),key=lambda r:r['selection_hash']):
            k=key(r['protocol'],r['endpoints'])
            if k in used:continue
            used.add(k);selected.append(r);chosen+=1
            if chosen==4:break
        if chosen!=4:raise ValueError(f'Could not select four distinct new endpoint pairs for {group}')
    return selected,dict(counts)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
 a=p.parse_args();root=a.project_root.resolve()
 schema_path=root/'tools/GNN_reduced_features_v1/feature_schema.json'
 schema=json.loads(schema_path.read_bytes())
 if digest_file(schema_path)!='67dd573b910bf0d3e313cb8ada99f07618847b2a7bc1da473f8339527139ee61':raise ValueError('Frozen schema differs')
 config=root/'artifacts/preprocessing/numeric_preprocessor.json'
 if digest_file(config)!=schema['parent_preprocessor_sha256']:raise ValueError('Frozen preprocessor differs')
 exclusions_path=HERE/'development_exclusions.json'
 exclusions=json.loads(exclusions_path.read_text())
 if digest_file(exclusions_path)!=EXCLUSIONS_SHA:raise ValueError('Exclusion manifest changed')
 source=root/'data/raw/cicids2017/extracted/Tuesday-WorkingHours.pcap_ISCX.csv'
 print('Selecting 24 references from Tuesday CSV; no PCAP scan...',flush=True)
 source_sha=digest_file(source)
 refs,counts=select_references(source,exclusions)
 if digest_file(source)!=source_sha:raise ValueError('Source changed during selection')
 used={key(r['protocol'],r['endpoints']) for r in refs}
 excluded={key(r['protocol'],r['endpoints']) for r in exclusions}
 if len(refs)!=24 or len(used)!=24 or used&excluded:raise ValueError('Selection overlap or count failure')
 out=root/'artifacts/exporter_audit'/('reduced52_tuesday_selection_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
 out.mkdir(parents=True,exist_ok=False)
 reference_bytes=json.dumps(refs,indent=2,allow_nan=False).encode('utf-8')
 (out/'selected_references.json').write_bytes(reference_bytes)
 report={'status':'reference_selection_frozen','reference_count':24,'selection_seed':SEED,
 'strata':'4 endpoint pairs per TCP/UDP and duration group: under 1 second, 1 to under 60 seconds, 60 to 120 seconds',
 'source_csv_sha256':source_sha,'feature_schema_sha256':digest_file(schema_path),
 'preprocessor_sha256':digest_file(config),'selected_references_sha256':hashlib.sha256(reference_bytes).hexdigest(),
 'excluded_development_endpoint_pairs':len(excluded),'overlap_with_development_endpoints':0,
 'selection_counts':counts,'export_performed':False,'model_inference_performed':False,
 'full_exporter_compatibility_established':False,
 'scope':'Endpoint pairs excluded from bundled Monday development/selection references and nine Tuesday payload examples. Tuesday was previously inspected in whole-day audits; this is a fixed prospective fixture check, not a wholly untouched dataset or ML holdout.',
 'next_step':'Extract packets for these fixed endpoint pairs, preserve needed UDP context, inspect fragmentation, run frozen guard and compare retained features. Do not replace references based on results.'}
 (out/'selection_report.json').write_bytes(json.dumps(report,indent=2).encode('utf-8'))
 with zipfile.ZipFile(out/'reduced52_tuesday_selection_results.zip','x',zipfile.ZIP_DEFLATED) as z:
  for n in ('selection_report.json','selected_references.json'):z.write(out/n,n)
 print(json.dumps(report,indent=2));print('Upload:',out/'reduced52_tuesday_selection_results.zip')
if __name__=='__main__':
 try:main()
 except Exception as e:print('SELECTION STOPPED:',e,file=sys.stderr);sys.exit(1)

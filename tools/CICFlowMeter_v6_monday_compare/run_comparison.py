"""Disk-backed strict Monday flow alignment and frozen model-feature audit.
No row-order matching, deduplication, timezone assignment or model inference.
"""
import argparse,csv,gzip,hashlib,json,math,sqlite3,struct,sys,zipfile
from collections import Counter
from datetime import datetime
from decimal import Decimal,InvalidOperation
from pathlib import Path
from check_model_features import transform,EXPECTED_PREPROCESSOR_SHA256
from verify_long import ALIASES
HERE=Path(__file__).resolve().parent
ORIGINAL_SHA='96f26aea87d513073769b48ce204c2921791149e1c6225f7db65a3fed7973820'
EXPORT_SHA='5f02d3f0ae68c31adb5fc516713b30e4b0cdfd6f6689b069b17a7cd27c4ff016'
V6_SHA='b14ee797f304bd8cbdcb72a846efe8dec7349cdff9f52cf740e10203d2c7cc79'
DEFAULT_EXPORT='artifacts/exporter_audit/v6_full_monday_20261129_155744_459629/flows/Monday-WorkingHours_compat.pcap_Flow.csv'
CORE=['Flow Duration','Total Fwd Packets','Total Backward Packets','Total Length of Fwd Packets','Total Length of Bwd Packets']


def sha(path):
    with path.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()


def integer(s):
    x=Decimal(s.strip())
    if not x.is_finite() or x!=x.to_integral_value():raise ValueError('Noninteger signature field')
    return int(x)


def signature(row,candidate):
    def get(n):return row[ALIASES.get(n,n) if candidate else n]
    values=[integer(get('Protocol')),get('Source IP').strip(),integer(get('Source Port')),
            get('Destination IP').strip(),integer(get('Destination Port'))]
    values.extend(integer(get(n)) for n in CORE)
    return json.dumps(values,separators=(',',':'))


def unique_headers(headers,candidate):
    headers=[n.strip() for n in headers];counts=Counter(headers)
    if candidate and any(v!=1 for v in counts.values()):raise ValueError('Duplicate export headers')
    if not candidate and any(v!=1 and not (n=='Fwd Header Length' and v==2) for n,v in counts.items()):
        raise ValueError('Unexpected duplicate original header')
    seen=Counter();out=[]
    for name in headers:
        n=seen[name];seen[name]+=1;out.append(name if n==0 else name+'.'+str(n))
    if len(set(out))!=len(out):raise ValueError('Header disambiguation collision')
    return out


def database(path):
    db=sqlite3.connect(path)
    db.execute('PRAGMA cache_size=-32768');db.execute('PRAGMA temp_store=FILE')
    db.execute('CREATE TABLE rows(side TEXT, record INTEGER, sig TEXT, eligible INTEGER, protocol TEXT, raw TEXT, vec BLOB, PRIMARY KEY(side,record))')
    return db


def ingest(db,path,side,config,expected_columns=None):
    candidate=side=='export';counts=Counter();protocols=Counter();before=path.stat();batch=[]
    with path.open(encoding='utf-8-sig',newline='') as h:
        reader=csv.reader(h);rawheaders=next(reader,None)
        if not rawheaders:raise ValueError('Missing header')
        if expected_columns is not None and rawheaders!=expected_columns:raise ValueError('Export schema differs')
        headers=unique_headers(rawheaders,candidate)
        for record,values in enumerate(reader,1):
            if not values or not any(v.strip() for v in values):counts['empty_records']+=1;continue
            if len(values)!=len(headers):raise ValueError(f'{side} record {record} has wrong column count')
            row={n:v.strip() for n,v in zip(headers,values)};counts['rows']+=1
            if candidate and row['Export Metadata Version']!='legacy_candidate_v6':raise ValueError('Unexpected export metadata profile')
            protocols[row['Protocol']]+=1
            try:duration=Decimal(row['Flow Duration']);eligible=duration.is_finite() and duration>=0
            except InvalidOperation:eligible=False
            counts['valid_duration_rows' if eligible else 'invalid_duration_rows']+=1
            try:sig=signature(row,candidate)
            except (ValueError,InvalidOperation):sig=None;counts['invalid_signature_rows']+=1
            vec=struct.pack('<75f',*transform(row,config,candidate)) if eligible else None
            if not candidate and 'Fwd Header Length.1' in row and not numeric_equal(row['Fwd Header Length'],row['Fwd Header Length.1']):
                counts['duplicate_header_value_disagreement_rows']+=1
            batch.append((side,record,sig,int(eligible),row['Protocol'],json.dumps(row,separators=(',',':')),vec))
            if len(batch)>=2000:
                db.executemany('INSERT INTO rows VALUES(?,?,?,?,?,?,?)',batch);db.commit();batch=[]
            if counts['rows']%50000==0:print(f'{side}: indexed {counts["rows"]:,} rows...',flush=True)
        if batch:db.executemany('INSERT INTO rows VALUES(?,?,?,?,?,?,?)',batch);db.commit()
    after=path.stat()
    if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):raise ValueError('Input changed during indexing')
    for k in ['empty_records','invalid_duration_rows','invalid_signature_rows','duplicate_header_value_disagreement_rows']:counts.setdefault(k,0)
    return {'counts':dict(counts),'protocol_counts':dict(protocols),'column_count':len(headers)}


def numeric_equal(a,b):
    try:x,y=float(a),float(b)
    except (ValueError,TypeError):return a==b
    if math.isnan(x) or math.isnan(y):return math.isnan(x) and math.isnan(y)
    if math.isinf(x) or math.isinf(y):return x==y
    return math.isclose(x,y,rel_tol=1e-8,abs_tol=1e-8)


def compare(db,work,config):
    print('Building disk-backed signature groups...',flush=True)
    db.execute('CREATE INDEX signature_index ON rows(sig,side)')
    db.execute("CREATE TABLE groups AS SELECT sig, SUM(side='original') AS no, SUM(side='export') AS ne FROM rows WHERE sig IS NOT NULL GROUP BY sig")
    db.execute('CREATE UNIQUE INDEX group_signature ON groups(sig)');db.commit()
    coverage={}
    with gzip.open(work/'alignment_records.csv.gz','wt',encoding='utf-8',newline='') as h:
        writer=csv.writer(h);writer.writerow(['side','source_record','protocol','duration_eligible','alignment_status'])
        for side in ['original','export']:
            counts=Counter();valid=Counter()
            cursor=db.execute('SELECT r.record,r.protocol,r.eligible,r.sig,g.no,g.ne FROM rows r LEFT JOIN groups g ON g.sig=r.sig WHERE r.side=? ORDER BY r.record',(side,))
            for record,proto,eligible,sig,no,ne in cursor:
                status='invalid_signature' if sig is None else 'unmatched' if not no or not ne else 'unique' if no==ne==1 else 'ambiguous'
                counts[status]+=1
                if eligible:valid[status]+=1
                writer.writerow([side,record,proto,eligible,status])
            coverage[side]={'all_rows':dict(counts),'valid_duration_rows':dict(valid)}
    query="""SELECT a.record,b.record,a.protocol,a.eligible,b.eligible,a.raw,b.raw,a.vec,b.vec
      FROM groups g JOIN rows a ON a.sig=g.sig AND a.side='original'
      JOIN rows b ON b.sig=g.sig AND b.side='export' WHERE g.no=1 AND g.ne=1"""
    counts=Counter();features=Counter();rawdiffs=Counter();byprotocol={};maxdiff=Counter();examples=[];rawexamples=[]
    with gzip.open(work/'unique_pair_results.csv.gz','wt',encoding='utf-8',newline='') as h:
        writer=csv.writer(h);writer.writerow(['original_record','export_record','protocol','model_comparison_status','exact_equal_features','features_beyond_tolerance','maximum_absolute_difference'])
        for nr,nc,proto,er,ec,rawr,rawc,vr,vc in db.execute(query):
            counts['unique_pairs']+=1;a,b=json.loads(rawr),json.loads(rawc)
            for field,value in a.items():
                if field in ('Flow ID','Timestamp','Label','Source IP','Destination IP'):continue
                base='Fwd Header Length' if field=='Fwd Header Length.1' else field
                candidate=b[ALIASES.get(base,base)]
                if not numeric_equal(value,candidate):
                    rawdiffs[field]+=1
                    if len(rawexamples)<30:rawexamples.append({'original_record':nr,'export_record':nc,'field':field,'original':value,'export':candidate})
            if not er or not ec:
                counts['unique_pairs_excluded_invalid_duration']+=1
                writer.writerow([nr,nc,proto,'invalid_duration_not_transformed','','','']);continue
            x,y=struct.unpack('<75f',vr),struct.unpack('<75f',vc)
            different=[(name,u,v) for name,u,v in zip(config['output_features'],x,y) if not math.isclose(u,v,rel_tol=1e-6,abs_tol=1e-6)]
            exact=sum(u==v for u,v in zip(x,y));maximum=max(abs(u-v) for u,v in zip(x,y))
            status='model_feature_mismatches' if different else 'model_features_match'
            counts[status]+=1;byprotocol.setdefault(proto,Counter())[status]+=1
            if exact==75:counts['exact_75_float32_matches']+=1
            for name,u,v in different:features[name]+=1;maxdiff[name]=max(maxdiff[name],abs(u-v))
            if different and len(examples)<30:
                examples.append({'original_record':nr,'export_record':nc,'protocol':proto,'differences':[{'feature':n,'original':u,'export':v} for n,u,v in different]})
            writer.writerow([nr,nc,proto,status,exact,len(different),maximum])
            if counts['unique_pairs']%50000==0:print(f'Compared {counts["unique_pairs"]:,} uniquely aligned pairs...',flush=True)
    return {'coverage':coverage,'comparison_counts':dict(counts),'model_feature_mismatch_counts':dict(features),
        'model_feature_maximum_absolute_differences':dict(maxdiff),'raw_numeric_mismatch_counts':dict(rawdiffs),
        'by_protocol':{k:dict(v) for k,v in byprotocol.items()},'first_30_model_mismatch_examples':examples,'first_30_raw_mismatch_examples':rawexamples}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
    args=parser.parse_args();root=args.project_root.resolve()
    original=root/'data/raw/cicids2017/extracted/Monday-WorkingHours.pcap_ISCX.csv'
    exported=root/DEFAULT_EXPORT;parameters=root/'artifacts/preprocessing/numeric_preprocessor.json'
    inputs=[(original,ORIGINAL_SHA),(exported,EXPORT_SHA),(parameters,EXPECTED_PREPROCESSOR_SHA256)]
    stats={}
    for path,expected in inputs:
        print(f'Verifying {path.name}...',flush=True);s=path.stat();stats[path]=(s.st_size,s.st_mtime_ns)
        if sha(path)!=expected:raise ValueError(f'Input hash differs: {path}')
    config=json.loads(parameters.read_text(encoding='utf-8'))
    work=root/'artifacts/exporter_audit'/('v6_monday_comparison_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    work.mkdir(parents=True,exist_ok=False);print(f'Comparison directory: {work}',flush=True)
    db=database(work/'comparison.sqlite')
    try:
        info={'original':ingest(db,original,'original',config),
              'export':ingest(db,exported,'export',config,json.loads((HERE/'expected_columns.json').read_text()))}
        if any(v['counts']['rows']!=529918 for v in info.values()):raise ValueError('Unexpected full Monday row count')
        result=compare(db,work,config)
    finally:db.close()
    for path,_ in inputs:
        s=path.stat()
        if stats[path]!=(s.st_size,s.st_mtime_ns):raise ValueError(f'Input changed: {path}')
    report={'status':'strict_full_monday_comparison_complete','inputs':info,**result,
        'original_csv_sha256':ORIGINAL_SHA,'export_csv_sha256':EXPORT_SHA,'preprocessor_sha256':EXPECTED_PREPROCESSOR_SHA256,
        'candidate_jar_sha256':V6_SHA,'matching_rule':'Unique exact directed IPs/ports, protocol, duration, directional packet counts and directional byte totals. No row-order or timestamp matching. Ambiguous groups are not paired.',
        'raw_numeric_rtol':1e-8,'raw_numeric_atol':1e-8,'model_feature_rtol':1e-6,'model_feature_atol':1e-6,
        'original_duplicate_header_rule':'Preserve first Fwd Header Length for model input; separately compare the second occurrence as Fwd Header Length.1.',
        'invalid_duration_rule':'Retained in raw alignment audit; negative/nonfinite duration rows excluded from model-feature transformation, without deleting source data.',
        'limitations':['Exact core matching can leave rows unmatched when original formatting rounded a core quantity; unmatched is not proof of a missing packet.',
        'Repeated core signatures remain ambiguous even if multiplicities agree. No forced or feature-based matching.',
        'Uniqueness under these fields is an alignment rule, not proof of packet-level identity.',
        'Timestamps, timezone, complete graph windows, node features, predictions, and other days are not validated here.'],
        'preprocessing_refitted':False,'model_inference_performed':False,'input_files_modified':False,
        'full_exporter_compatibility_established':False}
    path=work/'full_monday_comparison.json';path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    bundle=work/'v6_monday_comparison_results.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        for p in [path,work/'alignment_records.csv.gz',work/'unique_pair_results.csv.gz']:z.write(p,p.name)
    print('\nFULL MONDAY STRICT COMPARISON COMPLETE — inspect coverage and all mismatches')
    print(json.dumps(report['coverage'],indent=2));print(json.dumps(report['comparison_counts'],indent=2))
    print(f'Upload this ZIP: {bundle}')
    print(f'Local disk-backed audit retained: {work / "comparison.sqlite"}')


if __name__=='__main__':
    try:main()
    except Exception as e:print(f'\nCOMPARISON STOPPED: {e}',file=sys.stderr);raise SystemExit(1)

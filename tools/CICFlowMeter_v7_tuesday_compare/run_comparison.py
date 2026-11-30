"""Tuesday original-reference comparison with frozen V7, labels used only for reporting."""
import argparse,csv,gzip,json,shutil,sys,zipfile
from collections import Counter,defaultdict
from datetime import datetime
from pathlib import Path
import comparison as engine
import export_helpers as export
HERE=Path(__file__).resolve().parent
EXPORT_DIR='artifacts/exporter_audit/v7_full_tuesday_20261130_025550_615280'
EXPECTED_LABELS={'BENIGN':432074,'FTP-Patator':7938,'SSH-Patator':5897}

def label_report(db,work):
    db.execute('CREATE TABLE pair_status(original_record INTEGER PRIMARY KEY,status TEXT)')
    with gzip.open(work/'unique_pair_results.csv.gz','rt',encoding='utf-8',newline='') as h:
        batch=[]
        for row in csv.DictReader(h):
            batch.append((int(row['original_record']),row['model_comparison_status']))
            if len(batch)>=2000:db.executemany('INSERT INTO pair_status VALUES(?,?)',batch);batch=[]
        if batch:db.executemany('INSERT INTO pair_status VALUES(?,?)',batch)
    db.commit()
    labels=defaultdict(lambda:{'rows':0,'invalid_duration_rows':0,'alignment':Counter(),'valid_duration_alignment':Counter(),'unique_pair_feature_results':Counter()})
    query='''SELECT r.raw,r.eligible,r.sig,g.no,g.ne,p.status FROM rows r
    LEFT JOIN groups g ON g.sig=r.sig LEFT JOIN pair_status p ON p.original_record=r.record
    WHERE r.side='original' ORDER BY r.record'''
    for raw,eligible,sig,no,ne,pair_status in db.execute(query):
        label=json.loads(raw)['Label'].strip();item=labels[label];item['rows']+=1
        status='invalid_signature' if sig is None else 'unmatched' if not no or not ne else 'unique' if no==ne==1 else 'ambiguous'
        item['alignment'][status]+=1
        if eligible:item['valid_duration_alignment'][status]+=1
        else:item['invalid_duration_rows']+=1
        if pair_status:item['unique_pair_feature_results'][pair_status]+=1
    return dict(labels)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
    ap.add_argument('--export-dir',type=Path)
    args=ap.parse_args();root=args.project_root.resolve()
    work=args.export_dir or Path(EXPORT_DIR)
    if not work.is_absolute():work=root/work
    guards={}
    for name,expected in json.loads((HERE/'reviewed_export_hashes.json').read_text()).items():
        path=work/name
        if export.sha(path)!=expected:raise ValueError(f'Reviewed export report changed: {name}')
        guards[path]=expected
    manifest=json.loads((work/'export_manifest.json').read_text());inspection=json.loads((work/'full_tuesday_inspection.json').read_text())
    if manifest['candidate_jar_sha256']!=export.V7_SHA or manifest['source_pcap_sha256']!=export.PCAP_SHA or manifest['exit_code']!=0:raise ValueError('Export provenance differs')
    frozen=json.loads((HERE/'frozen_environment.json').read_text())
    export.verify_runtime(Path(manifest['frozen_v7_directory']),frozen)
    original=root/'data/raw/cicids2017/extracted/Tuesday-WorkingHours.pcap_ISCX.csv'
    csvpath=work/'flows/Tuesday-WorkingHours_compat.pcap_Flow.csv'
    pre=root/'artifacts/preprocessing/numeric_preprocessor.json'
    print('Checking CSV and preprocessing hashes...',flush=True)
    guards[csvpath]=inspection['input_csv_sha256'];guards[pre]=engine.EXPECTED_PREPROCESSOR_SHA256
    for p,expected in guards.items():
        if export.sha(p)!=expected:raise ValueError(f'Input hash differs: {p}')
    # First-use fingerprint: do not claim an independently authenticated Tuesday CSV hash.
    guards[original]=export.sha(original)
    config=json.loads(pre.read_text())
    if config['fitted_split']!='train' or config['training_rows']!=1668477 or config['output_feature_count']!=75:raise ValueError('Wrong frozen preprocessing')
    if shutil.disk_usage(work).free<8*1024**3:raise ValueError('At least 8 GiB free disk space required')
    out=work/('comparison_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(exist_ok=False)
    print(f'Comparison output: {out}',flush=True)
    db=engine.database(out/'comparison.sqlite')
    try:
        inputs={'original':engine.ingest(db,original,'original',config),
                'export':engine.ingest(db,csvpath,'export',config,json.loads((HERE/'expected_columns.json').read_text()))}
        if inputs['original']['counts']['rows']!=445909 or inputs['original']['counts']['invalid_duration_rows']!=17:raise ValueError('Original Tuesday row/duration counts differ from prior preparation')
        if inputs['original']['column_count']!=85 or inputs['original']['counts']['empty_records']!=0:raise ValueError('Unexpected original Tuesday CSV structure')
        if inputs['export']['counts']['rows']!=445908 or inputs['export']['counts']['invalid_duration_rows']!=17:raise ValueError('Export count differs from reviewed summary')
        results=engine.compare(db,out,config)
        labels=label_report(db,out)
        if {k:v['rows'] for k,v in labels.items()}!=EXPECTED_LABELS:raise ValueError('Original label inventory differs from prior Tuesday preparation')
    finally:db.close()
    for p,expected in guards.items():
        if export.sha(p)!=expected:raise ValueError(f'Input changed during audit: {p}')
    report={'status':'full_tuesday_comparison_complete','profile':'legacy_candidate_v7','inputs':inputs,**results,'by_original_label':labels,
      'candidate_jar_sha256':export.V7_SHA,'original_csv_sha256':guards[original],'original_hash_basis':'First-use local fingerprint, checked before and after; not independently authenticated publisher hash.',
      'export_csv_sha256':guards[csvpath],'preprocessor_sha256':guards[pre],'source_pcap_sha256':export.PCAP_SHA,'export_directory':str(work),
      'matching_rule':'Exact directed source/destination IP+port, protocol, duration, forward/backward packet counts and byte totals. Labels, timestamp, Flow ID and row order excluded. Only 1-to-1 signatures paired.',
      'original_duplicate_header_rule':'First Fwd Header Length retained; second stored as Fwd Header Length.1 for raw inspection.',
      'invalid_duration_rule':'Negative or nonfinite durations retained in coverage, excluded from model-feature transformation.',
      'raw_numeric_rtol':1e-8,'raw_numeric_atol':1e-8,'model_feature_rtol':1e-6,'model_feature_atol':1e-6,
      'limitations':['Duplicate signatures are ambiguous and are never arbitrarily paired.','An unmatched signature is not proof of an absent packet flow; changed extraction fields can prevent matching.','Labels are original-reference annotations used after alignment only; exporter labels are not adopted.','No timestamp alignment, graph comparison or model inference performed.','Tuesday is a training day for the frozen model, not held-out model evaluation.','All raw differences remain reported, including dropped model features.'],
      'model_inference_performed':False,'preprocessing_refitted':False,'input_files_modified':False,'full_exporter_compatibility_established':False}
    reportpath=out/'full_tuesday_comparison.json';reportpath.write_text(json.dumps(report,indent=2),encoding='utf-8')
    (out/'run_code_hashes.json').write_text(json.dumps({p.name:export.sha(p) for p in HERE.glob('*.py')},indent=2))
    bundle=out/'v7_tuesday_comparison_results.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        for p in [reportpath,out/'alignment_records.csv.gz',out/'unique_pair_results.csv.gz',out/'run_code_hashes.json',work/'export_manifest.json',work/'full_tuesday_inspection.json']:z.write(p,p.name)
    print('\nTUESDAY COMPARISON COMPLETE — differences need review')
    print(json.dumps(results['coverage'],indent=2));print(json.dumps(results['comparison_counts'],indent=2));print(json.dumps(labels,indent=2))
    print(f'Upload: {bundle}')
    print('Keep the CSV files and comparison.sqlite locally.')

if __name__=='__main__':
    try:main()
    except Exception as exc:print(f'\nCOMPARISON STOPPED: {exc}',file=sys.stderr);sys.exit(1)

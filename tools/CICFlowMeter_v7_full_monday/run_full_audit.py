"""Frozen V7 Monday export and disk-backed original CSV feature comparison."""
import argparse,json,shutil,sys,zipfile
from datetime import datetime
from pathlib import Path
import run_export as export
import comparison as compare
HERE=Path(__file__).resolve().parent

def checked_export(work):
    manifest=json.loads((work/'export_manifest.json').read_text())
    inspection=json.loads((work/'full_monday_inspection.json').read_text())
    if (manifest['profile']!='legacy_candidate_v7' or manifest['candidate_jar_sha256']!=export.V7_SHA
        or manifest['source_pcap_sha256']!=export.PCAP_SHA or manifest['exit_code']!=0
        or not manifest['source_stat_unchanged'] or manifest['missing_context_log_lines']!=0):
        raise ValueError('Export provenance/health checks failed')
    stats=manifest['packet_statistics']
    if stats['total']!=export.PACKETS or stats['valid']+stats['discarded']!=export.PACKETS:
        raise ValueError('Export packet statistics differ')
    counts=inspection['counts']
    for name in ['empty_records','malformed_records','unexpected_metadata_version_rows','invalid_epoch_metadata_rows','invalid_duration_rows','duration_vs_metadata_difference_rows']:
        if counts[name]:raise ValueError(f'Export structure issue: {name}')
    path=work/'flows/Monday-WorkingHours_compat.pcap_Flow.csv'
    if export.sha(path)!=inspection['input_csv_sha256']:raise ValueError('Export CSV differs from inspection hash')
    return path,manifest,inspection

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
    parser.add_argument('--v7-dir',type=Path)
    parser.add_argument('--resume-export-dir',type=Path,help='Reuse an existing successful frozen V7 export; verify provenance/hash, create fresh comparison.')
    args=parser.parse_args();root=args.project_root.resolve()
    original=root/'data/raw/cicids2017/extracted/Monday-WorkingHours.pcap_ISCX.csv'
    parameters=root/'artifacts/preprocessing/numeric_preprocessor.json'
    guards={original:compare.ORIGINAL_SHA,parameters:compare.EXPECTED_PREPROCESSOR_SHA256}
    for path,expected in guards.items():
        print(f'Checking {path.name}...',flush=True)
        if export.sha(path)!=expected:raise ValueError(f'Input hash differs: {path}')
    config=json.loads(parameters.read_text())
    if shutil.disk_usage(root).free<8*1024**3:raise ValueError('Allow at least 8 GiB free disk space for the full audit database and export')
    if args.resume_export_dir:
        work=args.resume_export_dir if args.resume_export_dir.is_absolute() else root/args.resume_export_dir
    else:
        sys.argv=[str(HERE/'run_export.py'),'--project-root',str(root)]
        if args.v7_dir:sys.argv.extend(['--v7-dir',str(args.v7_dir)])
        work=export.main()
    csvpath,manifest,inspection=checked_export(work)
    frozen=json.loads((HERE/'frozen_environment.json').read_text())
    export.verify_runtime(Path(manifest['frozen_v7_directory']),frozen)
    guards[csvpath]=inspection['input_csv_sha256']
    output=work/('comparison_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));output.mkdir(exist_ok=False)
    print(f'Comparison output: {output}',flush=True)
    db=compare.database(output/'comparison.sqlite')
    try:
        inputs={'original':compare.ingest(db,original,'original',config),
                'export':compare.ingest(db,csvpath,'export',config,json.loads((HERE/'expected_columns.json').read_text()))}
        if inputs['original']['counts']['rows']!=529918:raise ValueError('Unexpected original Monday count')
        if inputs['export']['counts']['rows']!=inspection['counts']['nonempty_data_rows']:raise ValueError('Export row count changed')
        results=compare.compare(db,output,config)
    finally:db.close()
    for path,expected in guards.items():
        if export.sha(path)!=expected:raise ValueError(f'Input changed: {path}')
    export.verify_runtime(Path(manifest['frozen_v7_directory']),frozen)
    baseline=json.loads((HERE/'v6_baseline_report.json').read_text())
    report={'status':'full_monday_comparison_complete','profile':'legacy_candidate_v7','inputs':inputs,**results,
       'candidate_jar_sha256':export.V7_SHA,'original_csv_sha256':compare.ORIGINAL_SHA,
       'export_csv_sha256':inspection['input_csv_sha256'],'preprocessor_sha256':compare.EXPECTED_PREPROCESSOR_SHA256,
       'export_directory':str(work),'matching_rule':baseline['matching_rule'],
       'raw_numeric_rtol':1e-8,'raw_numeric_atol':1e-8,'model_feature_rtol':1e-6,'model_feature_atol':1e-6,
       'original_duplicate_header_rule':baseline['original_duplicate_header_rule'],
       'invalid_duration_rule':baseline['invalid_duration_rule'],
       'v6_baseline_counts':baseline['comparison_counts'],'v6_baseline_coverage':baseline['coverage'],
       'limitations':baseline['limitations']+['V6 and V7 aggregate counts do not prove individual flows improved; inspect record-level coverage.', 'Full Monday was used during exporter development; this is not an independent validation set.'],
       'model_inference_performed':False,'preprocessing_refitted':False,'input_files_modified':False,
       'full_exporter_compatibility_established':False}
    reportpath=output/'full_monday_comparison.json';reportpath.write_text(json.dumps(report,indent=2),encoding='utf-8')
    bundle=output/'v7_full_monday_audit_results.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        for path in [reportpath,output/'alignment_records.csv.gz',output/'unique_pair_results.csv.gz',work/'export_manifest.json',work/'full_monday_inspection.json',work/'export_log_tail.txt']:
            z.write(path,path.name)
    print('\nV7 FULL MONDAY AUDIT COMPLETE — review differences and coverage')
    print(json.dumps(results['coverage'],indent=2));print(json.dumps(results['comparison_counts'],indent=2))
    print(f'Upload this ZIP: {bundle}')
    print('Keep the full CSV and comparison.sqlite locally; they are not in the upload ZIP.')

if __name__=='__main__':
    try:main()
    except Exception as e:print(f'\nAUDIT STOPPED: {e}',file=sys.stderr);sys.exit(1)

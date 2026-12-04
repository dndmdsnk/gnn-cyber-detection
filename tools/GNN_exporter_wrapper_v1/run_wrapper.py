"""One-command experimental export with explicit packet and flow accounting."""
import argparse,contextlib,hashlib,json,subprocess,sys,zipfile
from datetime import datetime
from pathlib import Path
import prepare_supported_capture as policy
import audit_supported_accounting as accounting
ROOT=Path(r'D:\gnn-cyber-detection')
FIXTURE_SHA='e4b7f2e33963bb591d2e2a4b093ba634af236f8b523c40f6e35d6c97a8225cf7'

def execute(args):
    # Version 1 deliberately supports only the validated fixture, not arbitrary/live traffic.
    source=args.input.resolve()
    if hashlib.sha256(source.read_bytes()).hexdigest()!=FIXTURE_SHA:
        raise ValueError('V1 supports only the reviewed padding_context.pcap fixture')
    out=args.output_root/('export_wrapper_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    out.mkdir(parents=True,exist_ok=False)
    report={'status':'running','mode':'reviewed_fixture_export_wrapper',
            'model_inference_performed':False,'full_exporter_compatibility_established':False,
            'flow_completeness_guaranteed':False,'input_file':str(source)}
    print('Run directory:',out,flush=True)
    try:
        print('1/3 Filtering and logging unsupported packets...',flush=True)
        with (out/'filter.log').open('w',encoding='utf-8') as log,contextlib.redirect_stdout(log):
            packet_report=policy.process(source,out)
        policy_dir=Path(packet_report['output_file']).parent
        print('2/3 Running frozen experimental exporter...',flush=True)
        export_root=out/'export';export_root.mkdir()
        command=[sys.executable,str(Path(__file__).with_name('check_supported_export.py')),
                 '--policy-dir',str(policy_dir),'--guard-dir',str(args.guard_dir.resolve()),
                 '--v8-dir',str(args.v8_dir.resolve()),'--output-root',str(export_root.resolve())]
        with (out/'export_check.log').open('w',encoding='utf-8') as log:
            child=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT)
        if child.returncode:raise RuntimeError(f'Exporter check failed ({child.returncode}); see export_check.log')
        exports=list(export_root.glob('supported_export_*/supported_export_report.json'))
        if len(exports)!=1:raise RuntimeError('Expected exactly one export report')
        export_dir=exports[0].parent
        exporter=json.loads(exports[0].read_text(encoding='utf-8'))
        print('3/3 Reconciling packet counts and omitted flows...',flush=True)
        counts=accounting.audit(Path(packet_report['output_file']),export_dir/'supported_export_results.zip')
        (out/'flow_accounting.json').write_text(json.dumps(counts,indent=2),encoding='utf-8')
        if not counts['packet_accounting_passed']:raise RuntimeError('Flow accounting mismatch; inspect flow_accounting.json')
        report.update(status='fixture_export_and_accounting_passed',
            input_packets=packet_report['input_packets'],accepted_packets=packet_report['accepted_packets'],
            excluded_packets=packet_report['excluded_packets'],exclusion_counts={k:v for k,v in packet_report['counts_by_reason'].items() if not k.startswith('accepted_')},
            exported_flow_rows=counts['csv_flow_rows'],exported_flow_packets=counts['csv_packet_total'],
            omitted_single_packet_flows=counts['independent_replay_omitted_singleton_flows'],
            omitted_packets=counts['omitted_packet_count'],packet_accounting_passed=True,
            protocol_flow_counts=exporter['rows_by_protocol'],
            candidate_jar_sha256=exporter['candidate_jar_sha256'],
            input_sha256=packet_report['input_sha256'],filtered_capture_sha256=packet_report['output_sha256'],
            export_directory=str(export_dir),
            limitations=['Only the reviewed small fixture is supported by wrapper v1.',
              'Single-packet flows are omitted by the frozen exporter, not classified as benign.',
              'Unsupported packets are excluded and logged; no fragment reassembly.',
              'Historical payload-feature differences remain unresolved; no model inference.'])
    except Exception as exc:
        report.update(status='failed',error=str(exc))
    except KeyboardInterrupt:
        report.update(status='interrupted',error='User interrupted this run')
    finally:
        target=out/'wrapper_report.json';target.write_text(json.dumps(report,indent=2),encoding='utf-8')
        bundle=out/'exporter_wrapper_results.zip'
        with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(out.rglob('*')):
                if path.is_file() and path.suffix in ('.json','.jsonl','.csv','.log'):
                    archive.write(path,path.relative_to(out))
        print(json.dumps(report,indent=2));print('Upload:',bundle)
    return 0 if report['status']=='fixture_export_and_accounting_passed' else 1

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,default=ROOT/'tools/CICFlowMeter_payload_candidate_v8/fixtures/padding_context.pcap')
    p.add_argument('--guard-dir',type=Path,default=ROOT/'artifacts/exporter_audit/v8_protocol_guard_20261203_164601_805760')
    p.add_argument('--v8-dir',type=Path,default=ROOT/'artifacts/exporter_audit/payload_candidate_v8_20261202_235425_702583')
    p.add_argument('--output-root',type=Path,default=ROOT/'artifacts/exporter_audit')
    return execute(p.parse_args())
if __name__=='__main__':
    try:sys.exit(main())
    except Exception as exc:print('WRAPPER STOPPED:',exc,file=sys.stderr);sys.exit(1)

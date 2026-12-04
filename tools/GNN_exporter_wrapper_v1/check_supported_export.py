"""Run the frozen experimental guard on the small policy-filtered fixture."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime
from decimal import Decimal
import zipfile

ROOT = Path(r'D:\gnn-cyber-detection')
GUARD_HASH = '26c2fe08fc3aa818190034fe706eb54f895c31949533f6864914d6f1559d4852'
CAP_HASH = 'f7b0dbfeb50f2538320e479c2589f7d57811d6d1e5de144831a91834aa844ffd'

def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''): h.update(block)
    return h.hexdigest()

def verify(path, expected):
    if sha(path) != expected.lower(): raise ValueError(f'Fingerprint mismatch: {path}')

def integer(value):
    number = Decimal(value.strip())
    if not number.is_finite() or number != number.to_integral_value():
        raise ValueError(f'Expected integer value: {value!r}')
    return int(number)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy-dir', type=Path, default=ROOT/'artifacts/exporter_audit/supported_capture_20261203_165911_714245')
    parser.add_argument('--guard-dir', type=Path, default=ROOT/'artifacts/exporter_audit/v8_protocol_guard_20261203_164601_805760')
    parser.add_argument('--v8-dir', type=Path, default=ROOT/'artifacts/exporter_audit/payload_candidate_v8_20261202_235425_702583')
    parser.add_argument('--output-root', type=Path, default=ROOT/'artifacts/exporter_audit')
    args = parser.parse_args()
    report_path = args.policy_dir/'packet_policy_report.json'
    policy = json.loads(report_path.read_text(encoding='utf-8-sig'))
    capture = args.policy_dir/'supported_packets.pcap'
    if policy['policy'] != 'ipv4_tcp_udp_unfragmented_v1' or policy['accepted_packets'] != 8685:
        raise ValueError('This check is limited to the reviewed small fixture')
    if not policy['accounting_passed'] or policy['output_sha256'] != CAP_HASH:
        raise ValueError('Unexpected packet-policy report')
    verify(capture, CAP_HASH)
    candidate = args.guard_dir/'CICFlowMeter-v8-protocol-guard.jar'
    verify(candidate, GUARD_HASH)
    manifest_path = args.v8_dir/'experiment_manifest.json'
    manifest = json.loads(manifest_path.read_text(encoding='utf-8-sig'))
    lib = args.v8_dir/'runtime/CICFlowMeter-4.0/lib'
    native = lib/'native/jnetpcap.dll'
    verify(native, manifest['native_jnetpcap_sha256'])
    jars = [candidate]
    dependencies = {}
    for name, expected in manifest['runtime_jar_hashes'].items():
        if name == 'CICFlowMeter-legacy-candidate.jar': continue
        if Path(name).name != name: raise ValueError('Invalid dependency name')
        path = lib/name
        verify(path, expected)
        jars.append(path)
        dependencies[name] = expected
    if os.name != 'nt': raise RuntimeError('Run this native exporter check on Windows')
    java_home = os.environ.get('JAVA_HOME')
    if not java_home: raise RuntimeError('JAVA_HOME is not set')
    java = Path(java_home)/'bin/java.exe'
    version = subprocess.run([str(java), '-version'], capture_output=True, text=True, check=True)
    if '1.8.' not in version.stdout + version.stderr: raise RuntimeError('This experiment requires Java 8')
    out = args.output_root/('supported_export_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    out.mkdir(parents=True, exist_ok=False)
    flows = out/'flows'
    flows.mkdir()
    log = out/'export.log'
    print(f'Experiment directory: {out}', flush=True)
    print('Exporting only the reviewed 8,685-packet fixture...', flush=True)
    command = [str(java), '-Xmx512m', f'-Djava.library.path={lib / "native"}', '-cp',
               os.pathsep.join(map(str, jars)), 'cic.cs.unb.ca.ifm.Cmd', str(capture), str(flows)]
    with log.open('w', encoding='utf-8') as stream:
        result = subprocess.run(command, cwd=flows, stdout=stream, stderr=subprocess.STDOUT)
    text = log.read_text(encoding='utf-8', errors='replace')
    markers = {name: text.count(name) for name in (
        'PAYLOAD_EXPERIMENT_UNSUPPORTED_PACKET', 'PAYLOAD_EXPERIMENT_FRAGMENT_FALLBACK',
        'PAYLOAD_EXPERIMENT_MISSING_UDP_CONTEXT', 'Exception', 'ERROR')}
    csv_files = sorted(flows.glob('*.csv'))
    counts = {}
    malformed = 0
    rows = 0
    if len(csv_files) == 1:
        with csv_files[0].open(encoding='utf-8-sig', newline='') as stream:
            reader = csv.DictReader(stream)
            fields = reader.fieldnames or []
            if 'Protocol' not in fields or len(fields) != len(set(fields)):
                raise ValueError(f'Unexpected CSV headers; inspect {csv_files[0]}')
            for row in reader:
                if not any(row.values()): continue
                if None in row or any(v is None for v in row.values()):
                    malformed += 1
                    continue
                try: protocol = str(integer(row['Protocol']))
                except Exception:
                    malformed += 1
                    continue
                counts[protocol] = counts.get(protocol, 0) + 1
                rows += 1
    passed = (result.returncode == 0 and len(csv_files) == 1 and rows > 0 and
              malformed == 0 and set(counts) <= {'6', '17'} and not any(markers.values()))
    verify(capture, CAP_HASH)
    verify(candidate, GUARD_HASH)
    report = dict(status='supported_export_check_passed' if passed else 'needs_review',
        input_packets=8685, input_sha256=CAP_HASH, candidate_jar_sha256=GUARD_HASH,
        exporter_exit_code=result.returncode, csv_file_count=len(csv_files),
        parsed_flow_rows=rows, malformed_rows=malformed, rows_by_protocol=counts,
        log_marker_counts=markers, dependency_hashes=dependencies,
        model_inference_performed=False, model_inference_approved=False,
        full_exporter_compatibility_established=False,
        flow_completeness_guaranteed=False,
        scope='Small filtered fixture only; payload compatibility and graph completeness remain unresolved')
    output_report = out/'supported_export_report.json'
    output_report.write_text(json.dumps(report, indent=2), encoding='utf-8')
    bundle = out/'supported_export_results.zip'
    with zipfile.ZipFile(bundle, 'x', zipfile.ZIP_DEFLATED) as archive:
        for path in [output_report, log, report_path, *csv_files]: archive.write(path, path.name)
    print(json.dumps(report, indent=2))
    print(f'Upload: {bundle}')
    return 0 if passed else 2

if __name__ == '__main__':
    try: sys.exit(main())
    except Exception as exc:
        print(f'CHECK STOPPED: {exc}', file=sys.stderr)
        sys.exit(1)

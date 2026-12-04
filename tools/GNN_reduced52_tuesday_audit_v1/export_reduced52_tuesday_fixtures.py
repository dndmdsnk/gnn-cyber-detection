"""Run the frozen guard on the reviewed 24-reference fixture; no model inference."""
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
CAP_HASH = '0aa0a11ebd8e598cdc06b2de244a367a8d1c140566c0f6b46e0a466db3761237'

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
    parser.add_argument('--extraction-dir', type=Path)
    parser.add_argument('--guard-dir', type=Path, default=ROOT/'artifacts/exporter_audit/v8_protocol_guard_20261203_164601_805760')
    parser.add_argument('--v8-dir', type=Path, default=ROOT/'artifacts/exporter_audit/payload_candidate_v8_20261202_235425_702583')
    args = parser.parse_args()
    directory=args.extraction_dir
    if directory is None:
        matches=[]
        for path in (ROOT/'artifacts/exporter_audit').glob('reduced52_tuesday_extraction_*/extraction_report.json'):
            info=json.loads(path.read_text(encoding='utf-8-sig'))
            if info.get('fixture_sha256')==CAP_HASH and info.get('export_eligible') is True:matches.append(path.parent)
        if not matches:raise ValueError('Reviewed extraction not found; supply --extraction-dir')
        directory=sorted(matches)[0]
    elif not directory.is_absolute():directory=ROOT/directory
    report_path=directory/'extraction_report.json'
    policy=json.loads(report_path.read_text(encoding='utf-8-sig'))
    capture=directory/'endpoint_context.pcap'
    refs=directory/'selected_references.json'
    verify(refs,'a21caf1d7130aff8c2af04c117a617787df832e410b86e87b7a99dfc5997c032')
    if policy.get('export_eligible') is not True or policy.get('status')!='extraction_complete':
        raise ValueError('Extraction is not eligible for export')
    counts=policy['counts']
    if (counts.get('selected_address_pair_fragments',0)!=0 or
        sum(counts.get(k,0) for k in ['selected_tcp_packets','selected_udp_packets','additional_context_tcp_packets'])!=2903):
        raise ValueError('Unexpected extraction counts')
    verify(capture,CAP_HASH)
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
    out = ROOT/'artifacts/exporter_audit'/('reduced52_tuesday_export_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    out.mkdir(parents=True, exist_ok=False)
    flows = out/'flows'
    flows.mkdir()
    log = out/'export.log'
    print(f'Experiment directory: {out}', flush=True)
    print('Exporting the reviewed 2,903-packet fixture (not the full Tuesday capture)...', flush=True)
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
    report = dict(status='reduced52_tuesday_export_check_passed' if passed else 'needs_review',
        input_packets=2903, input_sha256=CAP_HASH, candidate_jar_sha256=GUARD_HASH,
        exporter_exit_code=result.returncode, csv_file_count=len(csv_files),
        parsed_flow_rows=rows, malformed_rows=malformed, rows_by_protocol=counts,
        log_marker_counts=markers, dependency_hashes=dependencies,
        model_inference_performed=False, model_inference_approved=False,
        full_exporter_compatibility_established=False,
        flow_completeness_guaranteed=False,
        scope='24 frozen Tuesday references and preceding TCP context; retained-feature comparison remains pending; not a complete graph window',
        reference_count=24, references_sha256=sha(refs),feature_comparison_performed=False)
    output_report = out/'reduced52_tuesday_export_report.json'
    output_report.write_text(json.dumps(report, indent=2), encoding='utf-8')
    bundle = out/'reduced52_tuesday_export_results.zip'
    with zipfile.ZipFile(bundle, 'x', zipfile.ZIP_DEFLATED) as archive:
        for path in [output_report, log, report_path, refs, *csv_files]: archive.write(path, path.name)
    print(json.dumps(report, indent=2))
    print(f'Upload: {bundle}')
    return 0 if passed else 2

if __name__ == '__main__':
    try: sys.exit(main())
    except Exception as exc:
        print(f'CHECK STOPPED: {exc}', file=sys.stderr)
        sys.exit(1)

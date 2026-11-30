"""Run the existing V2 candidate JAR on three small fixtures, without rebuilding."""
import argparse
import csv
import hashlib
import json
import math
import os
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Packet-derived candidate segments; alignment is investigated, not assumed globally.
SEGMENTS = {
    "tcp_60537": (1499095150316511, 1499095270316498),
    "tcp_39778": (1499104017830149, 1499104137830124),
    "udp_55421": (1499111214081570, 1499111334081535),
}
ALIASES = {
    "Source IP": "Src IP", "Destination IP": "Dst IP",
    "Source Port": "Src Port", "Destination Port": "Dst Port",
    "Total Fwd Packets": "Total Fwd Packet", "Total Backward Packets": "Total Bwd packets",
    "Total Length of Fwd Packets": "Total Length of Fwd Packet",
    "Total Length of Bwd Packets": "Total Length of Bwd Packet",
    "Min Packet Length": "Packet Length Min", "Max Packet Length": "Packet Length Max",
    "Avg Fwd Segment Size": "Fwd Segment Size Avg", "Avg Bwd Segment Size": "Bwd Segment Size Avg",
    "CWE Flag Count": "CWR Flag Count", "Fwd Avg Bytes/Bulk": "Fwd Bytes/Bulk Avg",
    "Bwd Avg Bytes/Bulk": "Bwd Bytes/Bulk Avg", "Fwd Avg Packets/Bulk": "Fwd Packet/Bulk Avg",
    "Bwd Avg Packets/Bulk": "Bwd Packet/Bulk Avg", "Fwd Avg Bulk Rate": "Fwd Bulk Rate Avg",
    "Bwd Avg Bulk Rate": "Bwd Bulk Rate Avg", "Init_Win_bytes_forward": "FWD Init Win Bytes",
    "Init_Win_bytes_backward": "Bwd Init Win Bytes", "act_data_pkt_fwd": "Fwd Act Data Pkts",
    "min_seg_size_forward": "Fwd Seg Size Min",
}


def sha(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def compare(path, reference):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or len(reader.fieldnames) != 95 or len(set(reader.fieldnames)) != 95:
            raise ValueError(f"Expected 95 unique candidate columns: {path}")
        rows = list(reader)
    if any(None in row or None in row.values() for row in rows):
        raise ValueError(f"Malformed candidate rows: {path}")
    if any(row["Export Metadata Version"] != "legacy_candidate_v2" for row in rows):
        raise ValueError("CSV has a different exporter profile")
    name = reference["fixture"]
    start, end = SEGMENTS[name]
    result = {"fixture": name, "original_record": reference["parsed_source_record"],
              "candidate_rows": len(rows), "candidate_csv_sha256": sha(path),
              "expected_packet_segment_start_us": start, "expected_packet_segment_end_us": end}
    hits = [row for row in rows if int(row["Export Flow Start Unix Us"]) == start
            and int(row["Export Flow Last Seen Unix Us"]) == end]
    if len(hits) != 1:
        return {**result, "status": "segment_not_uniquely_matched", "matching_segments": len(hits),
                "available_segments": [{k: row[k] for k in ("Export Flow Start Unix Us",
                 "Export Flow Last Seen Unix Us", "Flow Duration", "Total Fwd Packet", "Total Bwd packets")}
                 for row in rows]}
    row = hits[0]
    original = {f["column_name"]: f["original_value"] for f in reference["fields"]}
    identity = ("Source IP", "Destination IP", "Source Port", "Destination Port", "Protocol")
    if any(row[ALIASES.get(k, k)] != original[k] for k in identity):
        return {**result, "status": "segment_endpoint_mismatch"}
    checks = []
    for field in reference["fields"]:
        name = field["column_name"]
        if name in {"Flow ID", "Timestamp", "Label", "Source IP", "Destination IP"}:
            continue
        a, b = float(field["original_value"]), float(row[ALIASES.get(name, name)])
        equal = math.isfinite(a) and math.isfinite(b) and math.isclose(a, b, rel_tol=1e-8, abs_tol=1e-8)
        checks.append({"field": name, "original_column_position": field["column_position"],
                       "original_string": field["original_value"],
                       "candidate_string": row[ALIASES.get(name, name)], "matches": equal})
    mismatches = [c for c in checks if not c["matches"]]
    return {**result, "status": "compared_with_mismatches" if mismatches else "selected_record_values_match",
            "numeric_column_checks": len(checks), "mismatch_count": len(mismatches),
            "checks": checks, "mismatches": mismatches,
            "alignment_basis": "Exact packet-derived candidate start/end and oriented endpoints; original duration and packet counts are included in comparisons. No global timezone mapping asserted."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=Path(r"D:\gnn-cyber-detection"))
    parser.add_argument("--candidate-dir", type=Path)
    args = parser.parse_args()
    if os.name != "nt":
        raise RuntimeError("This runner uses the existing Windows native exporter runtime")
    root = args.project_root.resolve()
    candidate = (args.candidate_dir or root / "artifacts/exporter_audit/legacy_candidate_20261127_211925_626456").resolve()
    jar = candidate / "CICFlowMeter-legacy-candidate.jar"
    runtime = candidate / "runtime/CICFlowMeter-4.0"
    java_home = os.environ.get("JAVA_HOME")
    if not java_home:
        raise RuntimeError("JAVA_HOME is not set. Use the existing JDK 8 PowerShell session.")
    java = Path(java_home) / "bin/java.exe"
    for path in (java, jar, runtime / "lib/native/jnetpcap.dll", candidate / "experiment_manifest.json"):
        if not path.is_file():
            raise FileNotFoundError(path)
    provenance = json.loads((candidate / "experiment_manifest.json").read_text(encoding="utf-8"))
    if provenance["profile"] != "legacy_candidate_v2" or sha(jar) != provenance["candidate_jar_sha256"]:
        raise ValueError("Candidate profile or JAR hash differs from the V2 experiment")
    manifest = json.loads((HERE / "fixture_hashes.json").read_text(encoding="utf-8"))
    for filename, expected in manifest.items():
        if sha(HERE / "fixtures" / filename) != expected:
            raise ValueError(f"Fixture hash mismatch: {filename}")
    version = subprocess.run([str(java), "-version"], capture_output=True, text=True, check=True)
    version_text = version.stdout + version.stderr
    if 'version "1.8.' not in version_text:
        raise RuntimeError("Run this comparison with the existing Java 8 installation")
    reference = json.loads((HERE / "fixtures/original_long_references.json").read_text(encoding="utf-8"))
    work = root / "artifacts/exporter_audit" / ("long_candidate_v2_" + datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    work.mkdir(parents=True, exist_ok=False)
    print(f"Audit directory: {work}", flush=True)
    dependencies = [p for p in sorted((runtime / "lib").glob("*.jar")) if p.name != "CICFlowMeter-4.0.jar"]
    classpath = os.pathsep.join(str(p) for p in [jar] + dependencies)
    results = []
    for ref in reference["records"]:
        name = ref["fixture"]
        flow_dir = work / name
        flow_dir.mkdir()
        command = [str(java), "-Xmx512m", f"-Djava.library.path={runtime / 'lib/native'}",
                   "-cp", classpath, "cic.cs.unb.ca.ifm.Cmd",
                   str(HERE / "fixtures" / (name + ".pcap")), str(flow_dir)]
        print(f"Exporting {name}...", flush=True)
        with (work / (name + "_export.log")).open("w", encoding="utf-8") as log:
            completed = subprocess.run(command, cwd=work, stdout=log, stderr=subprocess.STDOUT)
        if completed.returncode:
            raise RuntimeError(f"Exporter failed for {name}; send {work / (name + '_export.log')}")
        result = compare(flow_dir / (name + ".pcap_Flow.csv"), ref)
        results.append(result)
        print(f"  {result['status']}; mismatches: {result.get('mismatch_count', 'alignment unresolved')}", flush=True)
    report = {"status": "audit_complete", "profile": "legacy_candidate_v2",
              "candidate_directory": str(candidate), "candidate_jar_sha256": sha(jar),
              "java_version": version_text.strip(), "fixture_sha256": manifest,
              "records": results, "comparison_rtol": 1e-8, "comparison_atol": 1e-8,
              "excluded_fields": ["Flow ID", "Timestamp", "Label"],
              "original_capture_timestamps_shifted": False, "exporter_rebuilt": False,
              "model_inference_performed": False, "full_compatibility_approved": False,
              "scope": "Three selected original records; other exported segments are retained in CSVs but lack original reference comparisons here."}
    if report["candidate_jar_sha256"] != provenance["candidate_jar_sha256"]:
        raise ValueError("Candidate JAR changed during the audit")
    (work / "long_candidate_comparison.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    bundle = work / "long_candidate_results.zip"
    files = sorted(p for p in work.rglob("*") if p.is_file())
    with zipfile.ZipFile(bundle, "x", zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path, path.relative_to(work))
    print("\nLONG FIXTURE AUDIT COMPLETE (not compatibility approval)")
    print(f"Upload this ZIP: {bundle}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"\nAUDIT STOPPED: {exc}", file=sys.stderr)
        sys.exit(1)

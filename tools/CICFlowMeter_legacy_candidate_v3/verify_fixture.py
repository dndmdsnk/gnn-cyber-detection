"""Compare the two candidate flows with original records; keep every mismatch."""
import argparse
import csv
import json
import math
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALIASES = {
    "Source IP": "Src IP", "Destination IP": "Dst IP",
    "Source Port": "Src Port", "Destination Port": "Dst Port",
    "Total Fwd Packets": "Total Fwd Packet",
    "Total Backward Packets": "Total Bwd packets",
    "Total Length of Fwd Packets": "Total Length of Fwd Packet",
    "Total Length of Bwd Packets": "Total Length of Bwd Packet",
    "Min Packet Length": "Packet Length Min", "Max Packet Length": "Packet Length Max",
    "Avg Fwd Segment Size": "Fwd Segment Size Avg", "Avg Bwd Segment Size": "Bwd Segment Size Avg",
    "CWE Flag Count": "CWR Flag Count",
    "Fwd Avg Bytes/Bulk": "Fwd Bytes/Bulk Avg", "Bwd Avg Bytes/Bulk": "Bwd Bytes/Bulk Avg",
    "Fwd Avg Packets/Bulk": "Fwd Packet/Bulk Avg", "Bwd Avg Packets/Bulk": "Bwd Packet/Bulk Avg",
    "Fwd Avg Bulk Rate": "Fwd Bulk Rate Avg", "Bwd Avg Bulk Rate": "Bwd Bulk Rate Avg",
    "Init_Win_bytes_forward": "FWD Init Win Bytes", "Init_Win_bytes_backward": "Bwd Init Win Bytes",
    "act_data_pkt_fwd": "Fwd Act Data Pkts", "min_seg_size_forward": "Fwd Seg Size Min",
}
SKIP = {"Flow ID", "Timestamp", "Label"}
ENDPOINTS = {"Source IP": "192.168.10.9", "Destination IP": "192.168.10.3",
             "Source Port": "1031", "Destination Port": "88", "Protocol": "6"}
STARTS = {9: (1499082998033562, 1499082998034171),
          426718: (1499082998034219, 1499082998034271)}
CORE = {
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow Bytes/s", "Flow Packets/s", "Min Packet Length", "Max Packet Length",
    "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "Average Packet Size", "Down/Up Ratio", "Init_Win_bytes_forward",
    "Init_Win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward", "Subflow Fwd Packets", "Subflow Fwd Bytes",
    "Subflow Bwd Packets", "Subflow Bwd Bytes",
}
for d in ("Fwd", "Bwd"):
    CORE.update(f"{d} Packet Length {s}" for s in ("Min", "Max", "Mean", "Std"))
    CORE.update((f"{d} Header Length", f"{d} Packets/s", f"Avg {d} Segment Size", f"{d} IAT Total"))
for d in ("Flow", "Fwd", "Bwd"):
    CORE.update(f"{d} IAT {s}" for s in ("Min", "Max", "Mean", "Std"))
FLAG_BITS = {"FIN": 1, "SYN": 2, "RST": 4, "PSH": 8, "ACK": 16,
             "URG": 32, "ECE": 64, "CWR": 128}
FLAG_COLUMNS = {f"{flag} Flag Count" for flag in ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "CWE", "ECE")}


def verify(csv_path, report_path):
    with Path(csv_path).open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if len(reader.fieldnames or []) != 95 or len(set(reader.fieldnames)) != 95:
            raise ValueError("Expected 95 unique candidate columns.")
        rows = list(reader)
    if len(rows) != 2:
        raise ValueError(f"Expected exactly two candidate flows; found {len(rows)}.")
    if any(None in r or None in r.values() for r in rows):
        raise ValueError("Malformed candidate CSV row.")
    by_start = {int(r["Export Flow Start Unix Us"]): r for r in rows}
    if set(by_start) != {t[0] for t in STARTS.values()}:
        raise ValueError("Candidate start times do not match the supplied fixture.")
    reference = json.loads((HERE / "fixtures/original_1031_reference.json").read_text())
    results = []
    for record in reference["records"]:
        number = record["parsed_source_record"]
        start, end = STARTS[number]
        row = by_start[start]
        if row["Export Metadata Version"] != "legacy_candidate_v3":
            raise ValueError("Wrong exporter profile; candidate marker not found.")
        if int(row["Export Flow Last Seen Unix Us"]) != end:
            raise ValueError(f"Wrong completion time for reference record {number}.")
        for name, value in ENDPOINTS.items():
            if row[ALIASES.get(name, name)] != value:
                raise ValueError(f"Wrong endpoint/protocol: {name}")
        first_flags = 2 if number == 9 else 17
        for name, bit in FLAG_BITS.items():
            if int(row[f"Export First Packet {name}"]) != int(bool(first_flags & bit)):
                raise ValueError(f"True first-packet metadata changed: {name}")
        checks = []
        for field in record["fields"]:
            name = field["column_name"]
            if name in SKIP or name in ("Source IP", "Destination IP"):
                continue
            candidate = ALIASES.get(name, name)
            expected, actual = float(field["original_value"]), float(row[candidate])
            checks.append({"field": name, "original_column_position": field["column_position"],
                           "reference": expected, "candidate": actual,
                           "matches": math.isclose(actual, expected, rel_tol=1e-8, abs_tol=1e-8),
                           "required_in_this_stage": name in CORE or name in FLAG_COLUMNS})
        results.append({"reference_record": number, "checks": checks})
    failed = [dict(reference_record=r["reference_record"], **c)
              for r in results for c in r["checks"] if not c["matches"]]
    core_failures = [c for c in failed if c["required_in_this_stage"]]
    status = ("candidate_core_failed" if core_failures else
              "candidate_core_passed_with_remaining_mismatches" if failed else
              "fixture_values_match_only")
    report = {"status": status, "profile": "legacy_candidate_v3", "csv": str(Path(csv_path).resolve()),
              "reference_records": 2, "core_unique_fields_per_record": len(CORE),
              "candidate_flag_columns_per_record": 8, "records": results,
              "remaining_mismatches": failed,
              "excluded_from_comparison": sorted(SKIP),
              "comparison_rtol": 1e-8, "comparison_atol": 1e-8,
              "full_exporter_compatibility_established": False,
              "note": "Single selected TCP exchange. Bulk/active/idle were not patched. V3 exports subflow totals as an empirical CSV compatibility profile; this is not proof of historical algorithm recovery. Flag order is a candidate, not a globally validated mapping. No labels used for predictions; no inference performed."}
    Path(report_path).write_text(json.dumps(report, indent=2, allow_nan=False), encoding="utf-8")
    print("CANDIDATE FIXTURE CHECK:", status)
    for c in failed:
        print(f"  Record {c['reference_record']}: {c['field']} | original={c['reference']} candidate={c['candidate']}")
    print(f"Report: {Path(report_path).resolve()}")
    return not core_failures


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", required=True)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()
    raise SystemExit(0 if verify(args.csv, args.report) else 1)

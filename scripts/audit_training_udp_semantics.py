"""Read-only audit of UDP header/window semantics in original training CSVs.

Does not modify data, export packets, train, refit or run model inference.
Only valid-duration UDP rows contribute to feature statistics; exclusions are
reported separately, following the prior duration quarantine convention.
"""
import argparse
import csv
import hashlib
import json
from collections import Counter
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path

FILES = ["Monday-WorkingHours.pcap_ISCX.csv", "Tuesday-WorkingHours.pcap_ISCX.csv",
         "Wednesday-workingHours.pcap_ISCX.csv"]
WINDOWS = ["Init_Win_bytes_forward", "Init_Win_bytes_backward"]
HEADERS = [("Fwd Header Length", "Total Fwd Packets"),
           ("Bwd Header Length", "Total Backward Packets")]
MINIMUM = "min_seg_size_forward"


def number(text):
    try:
        value = Decimal(text.strip())
        return value if value.is_finite() else None
    except InvalidOperation:
        return None


def category(value):
    if value is None:
        return "missing_or_nonfinite"
    if value == -1:
        return "minus_one"
    if value < 0:
        return "other_negative"
    if value != value.to_integral_value():
        return "noninteger_nonnegative"
    return "zero" if value == 0 else "positive_integer"


def audit(path):
    counts = Counter()
    windows = {k: Counter() for k in WINDOWS}
    headers_stats = {h: Counter() for h, _ in HEADERS}
    minimum_categories, minimum_values = Counter(), Counter()
    examples = []
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        names = [x.strip() for x in next(reader)]
        required = ["Protocol", "Flow Duration", MINIMUM] + WINDOWS
        required += [x for pair in HEADERS for x in pair]
        positions = {}
        for name in required:
            found = [i for i, h in enumerate(names) if h == name]
            if not found or (len(found) > 1 and name != "Fwd Header Length"):
                raise ValueError(f"Missing/ambiguous column {name} in {path}")
            positions[name] = found[0]
        fwd_positions = [i for i, h in enumerate(names) if h == "Fwd Header Length"]
        for record, row in enumerate(reader, 1):
            counts["parsed_records"] += 1
            if record % 100000 == 0:
                print(f"  Inspected {record:,} records...", flush=True)
            if not row or all(not x.strip() for x in row):
                counts["empty_records"] += 1
                continue
            if len(row) != len(names):
                raise ValueError(f"Malformed record {record} in {path}")
            proto = number(row[positions["Protocol"]])
            if proto is None:
                counts["invalid_protocol_records"] += 1
                continue
            if proto != 17:
                counts["non_udp_records"] += 1
                continue
            counts["udp_records"] += 1
            duration = number(row[positions["Flow Duration"]])
            if duration is None or duration < 0:
                counts["udp_invalid_duration_excluded"] += 1
                continue
            counts["udp_valid_duration_records"] += 1
            data = {k: number(row[i]) for k, i in positions.items()}
            for k in WINDOWS:
                windows[k][category(data[k])] += 1
            minimum_categories[category(data[MINIMUM])] += 1
            if data[MINIMUM] is not None:
                minimum_values[str(data[MINIMUM])] += 1
            header_difference = False
            for h, p in HEADERS:
                a, n = data[h], data[p]
                if a is None or n is None or a < 0 or n < 0 or a != a.to_integral_value() or n != n.to_integral_value():
                    kind = "invalid_header_or_packet_count"
                elif a == 8 * n:
                    kind = "equals_8_times_packet_count"
                else:
                    kind = "differs_from_8_times_packet_count"
                    header_difference = True
                headers_stats[h][kind] += 1
            if any(number(row[i]) != data["Fwd Header Length"] for i in fwd_positions[1:]):
                counts["udp_duplicate_fwd_header_values_differ"] += 1
            if header_difference and len(examples) < 5:
                examples.append({"parsed_source_record": record,
                                 "fields": {k: row[i] for k, i in positions.items()}})
    for key in ("parsed_records", "empty_records", "invalid_protocol_records", "non_udp_records",
                "udp_records", "udp_invalid_duration_excluded", "udp_valid_duration_records",
                "udp_duplicate_fwd_header_values_differ"):
        counts.setdefault(key, 0)
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    return {"source_csv": str(path.resolve()), "source_sha256": digest,
            "duplicate_headers_preserved_by_position": {k: n for k, n in Counter(names).items() if n > 1},
            "counts": dict(counts), "window_value_categories": {k: dict(v) for k, v in windows.items()},
            "header_comparisons": {k: dict(v) for k, v in headers_stats.items()},
            "minimum_segment_categories": dict(minimum_categories),
            "minimum_segment_distinct_finite_values": len(minimum_values),
            "minimum_segment_most_common_values": minimum_values.most_common(15),
            "first_header_difference_examples": examples}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=Path(r"D:\gnn-cyber-detection"))
    args = parser.parse_args()
    sources = [args.project_root / "data/raw/cicids2017/extracted" / name for name in FILES]
    for source in sources:
        if not source.is_file():
            raise FileNotFoundError(source)
    results = []
    for source in sources:
        print(f"Inspecting UDP records: {source.name}", flush=True)
        results.append(audit(source))
    report = {"status": "inspection_complete", "scope": "Original Mon-Wed training CSVs, protocol 17, valid duration",
              "files": results, "header_comparison_basis": "8-byte UDP transport header per packet; an audit reference, not proof of the historical CSV feature definition",
              "limitations": ["CSV statistics do not establish the cause of header mismatches.",
                              "Selected-fixture agreement does not establish full exporter or model compatibility."],
              "input_modified": False, "model_inference_performed": False, "preprocessing_refitted": False}
    output = args.project_root / "artifacts/exporter_audit" / ("training_udp_semantics_" + datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    output.mkdir(parents=True, exist_ok=False)
    target = output / "training_udp_semantics.json"
    target.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\nTRAINING UDP SEMANTICS AUDIT COMPLETE")
    for result in results:
        print(Path(result["source_csv"]).name, result["counts"])
        print("Window fields:", result["window_value_categories"])
        print("Header fields:", result["header_comparisons"])
    print(f"Report: {target}")


if __name__ == "__main__":
    main()

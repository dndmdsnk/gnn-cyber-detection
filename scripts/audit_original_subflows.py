"""Survey original CICIDS2017 subflow values before broadening the candidate.

Read-only, standard-library-only. A long flow need not contain a >1s packet gap.
This survey cannot establish the original gap rule or exporter compatibility.
"""
import argparse
import csv
import hashlib
import heapq
import json
from collections import Counter
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path

PAIRS = [
    ("Total Fwd Packets", "Subflow Fwd Packets"),
    ("Total Length of Fwd Packets", "Subflow Fwd Bytes"),
    ("Total Backward Packets", "Subflow Bwd Packets"),
    ("Total Length of Bwd Packets", "Subflow Bwd Bytes"),
]


def snapshot(position, headers, row):
    return {
        "parsed_source_record": position,
        "fields": [{"column_position": i + 1, "column_name": name,
                    "original_value": row[i]} for i, name in enumerate(headers)],
    }


def audit(source, encoding="utf-8-sig"):
    counts = Counter()
    per_field = {sub: {"equal_to_total": 0, "different_from_total": 0,
                       "greater_than_total": 0, "zero_subflow_with_positive_total": 0}
                 for _, sub in PAIRS}
    duration_groups = {name: {"rows": 0, "all_four_equal": 0, "any_difference": 0}
                       for name in ("at_most_1_second", "over_1_second", "invalid_duration")}
    different_examples, longest_equal = [], []
    with source.open("r", encoding=encoding, newline="") as handle:
        reader = csv.reader(handle)
        headers = [s.strip() for s in next(reader)]
        required = {name for pair in PAIRS for name in pair} | {"Flow Duration"}
        positions = {}
        for name in required:
            found = [i for i, h in enumerate(headers) if h == name]
            if len(found) != 1:
                raise ValueError(f"Expected exactly one column {name!r}; found {len(found)}")
            positions[name] = found[0]
        for position, row in enumerate(reader, 1):
            counts["parsed_records"] += 1
            if not row or all(not v.strip() for v in row):
                counts["empty_records"] += 1
                continue
            if len(row) != len(headers):
                raise ValueError(f"Malformed source record {position}: column count differs.")
            try:
                values = {name: Decimal(row[positions[name]].strip())
                          for name in required if name != "Flow Duration"}
                if any(not v.is_finite() or v < 0 or v != v.to_integral_value()
                       for v in values.values()):
                    raise ValueError("nonfinite, negative or noninteger count/byte value")
            except (InvalidOperation, ValueError):
                counts["invalid_subflow_or_total_records"] += 1
                continue
            try:
                duration = Decimal(row[positions["Flow Duration"]].strip())
                if not duration.is_finite() or duration < 0:
                    raise ValueError("invalid duration")
                group = "over_1_second" if duration > 1_000_000 else "at_most_1_second"
            except (InvalidOperation, ValueError):
                duration, group = None, "invalid_duration"
            counts["compared_records"] += 1
            equal = True
            for total, sub in PAIRS:
                a, b = values[total], values[sub]
                same = a == b
                equal &= same
                per_field[sub]["equal_to_total" if same else "different_from_total"] += 1
                per_field[sub]["greater_than_total"] += int(b > a)
                per_field[sub]["zero_subflow_with_positive_total"] += int(b == 0 and a > 0)
            counts["all_four_equal" if equal else "any_subflow_difference"] += 1
            duration_groups[group]["rows"] += 1
            duration_groups[group]["all_four_equal" if equal else "any_difference"] += 1
            if not equal and len(different_examples) < 5:
                different_examples.append(snapshot(position, headers, row))
            if equal and duration is not None:
                key = (duration, position)
                if len(longest_equal) < 3 or key > longest_equal[0][:2]:
                    entry = (duration, position, snapshot(position, headers, row))
                    if len(longest_equal) < 3:
                        heapq.heappush(longest_equal, entry)
                    else:
                        heapq.heapreplace(longest_equal, entry)
            if position % 100_000 == 0:
                print(f"Inspected {position:,} source records...", flush=True)
    if not counts["compared_records"]:
        raise ValueError("No eligible source records could be compared.")
    for key in ("parsed_records", "empty_records", "invalid_subflow_or_total_records",
                "compared_records", "all_four_equal", "any_subflow_difference"):
        counts.setdefault(key, 0)
    duplicates = {h: n for h, n in Counter(headers).items() if n > 1}
    with source.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    return {
        "status": "inspection_complete",
        "source_csv": str(source.resolve()), "source_sha256": digest,
        "column_count": len(headers), "duplicate_headers_preserved_by_position": duplicates,
        "source_record_definition": "1-based parsed data-record position, excluding the header, before any exclusions",
        "comparison_pairs": [{"total_field": a, "subflow_field": b} for a, b in PAIRS],
        "counts": dict(counts), "per_field": per_field, "duration_groups": duration_groups,
        "first_differing_records": different_examples,
        "longest_all_equal_records": [entry[2] for entry in sorted(longest_equal, reverse=True)],
        "limitations": [
            "Original CSV survey only; not a candidate exporter test.",
            "Duration above one second does not prove an inter-packet gap above one second.",
            "Equality with totals does not by itself prove the historical subflow algorithm.",
            "Longest examples are selected for investigation, not random or independent evaluation data.",
        ],
        "input_modified": False, "model_inference_performed": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", default=r"D:\gnn-cyber-detection")
    parser.add_argument("--input", type=Path)
    parser.add_argument("--encoding", default="utf-8-sig")
    args = parser.parse_args()
    root = Path(args.project_root)
    source = args.input or root / "data/raw/cicids2017/extracted/Monday-WorkingHours.pcap_ISCX.csv"
    if not source.is_file():
        raise FileNotFoundError(source)
    print(f"Inspecting original CSV: {source}", flush=True)
    report = audit(source, args.encoding)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    out_dir = root / "artifacts/exporter_audit" / f"original_subflow_survey_{stamp}"
    out_dir.mkdir(parents=True, exist_ok=False)
    output = out_dir / "original_subflow_survey.json"
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\nORIGINAL SUBFLOW SURVEY COMPLETE")
    print(json.dumps(report["counts"], indent=2))
    print(f"Report: {output}")
    print("Input was not modified. No model inference or exporter run was performed.")


if __name__ == "__main__":
    main()

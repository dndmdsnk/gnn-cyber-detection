"""Read-only survey of exact subflow differences and scientific-notation precision.

Consistency with rounding is evidence about CSV representation, not proof of
the historical exporter algorithm. No values are repaired or fed to a model.
"""
import argparse
import csv
import hashlib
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
FILES = ["Monday-WorkingHours.pcap_ISCX.csv",
         "Tuesday-WorkingHours.pcap_ISCX.csv",
         "Wednesday-workingHours.pcap_ISCX.csv"]


def classify(total_text, subflow_text):
    total, subflow = Decimal(total_text), Decimal(subflow_text)
    if any(not x.is_finite() or x < 0 or x != x.to_integral_value()
           for x in (total, subflow)):
        raise ValueError("Nonfinite, negative or noninteger value")
    if total == subflow:
        return "exact_equal", None
    scientific = "e" in total_text.lower()
    quantum = Decimal(1).scaleb(total.as_tuple().exponent)
    consistent = scientific and quantum > 1 and abs(total - subflow) <= quantum / 2
    kind = "consistent_with_scientific_rounding" if consistent else "unexplained_difference"
    return kind, {"total_original_string": total_text,
                  "subflow_original_string": subflow_text,
                  "subflow_minus_total": str(subflow - total),
                  "total_uses_scientific_notation": scientific,
                  "total_last_printed_digit_quantum": str(quantum),
                  "classification": kind}


def survey(path):
    counts = Counter()
    by_field = {b: Counter() for _, b in PAIRS}
    examples = []
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        headers = [h.strip() for h in next(reader)]
        pos = {}
        for name in {n for pair in PAIRS for n in pair}:
            indices = [i for i, h in enumerate(headers) if h == name]
            if len(indices) != 1:
                raise ValueError(f"{path}: expected one {name!r} column")
            pos[name] = indices[0]
        for record, row in enumerate(reader, 1):
            counts["parsed_records"] += 1
            if not row or all(not x.strip() for x in row):
                counts["empty_records"] += 1
                continue
            if len(row) != len(headers):
                raise ValueError(f"{path}: malformed record {record}")
            differences = []
            for total, subflow in PAIRS:
                try:
                    kind, detail = classify(row[pos[total]].strip(), row[pos[subflow]].strip())
                except (InvalidOperation, ValueError):
                    kind, detail = "invalid_pair", None
                by_field[subflow][kind] += 1
                if kind not in ("exact_equal", "invalid_pair"):
                    differences.append({"total_field": total, "subflow_field": subflow, **detail})
                if kind == "invalid_pair":
                    counts["invalid_pair_cells"] += 1
            if differences:
                counts["rows_with_differences"] += 1
                counts["differing_pair_cells"] += len(differences)
                if len(examples) < 1000:
                    examples.append({"parsed_source_record": record, "differences": differences})
            if record % 100000 == 0:
                print(f"  {record:,} records inspected", flush=True)
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    for key in ("parsed_records", "empty_records", "rows_with_differences",
                "differing_pair_cells", "invalid_pair_cells"):
        counts.setdefault(key, 0)
    return {"source_csv": str(path.resolve()), "source_sha256": digest,
            "duplicate_headers_preserved_by_position": {
                h: n for h, n in Counter(headers).items() if n > 1},
            "counts": dict(counts), "per_field": {k: dict(v) for k, v in by_field.items()},
            "difference_examples": examples,
            "example_limit": 1000, "examples_truncated": counts["rows_with_differences"] > 1000}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=Path(r"D:\gnn-cyber-detection"))
    args = parser.parse_args()
    sources = [args.project_root / "data/raw/cicids2017/extracted" / f for f in FILES]
    for path in sources:
        if not path.is_file():
            raise FileNotFoundError(path)
    results = []
    for path in sources:
        print(f"Inspecting {path.name}", flush=True)
        results.append(survey(path))
    report = {"status": "inspection_complete", "files": results,
              "comparison_rule": "Exact Decimal comparison first. For differences only: a scientific-notation total with digit quantum > 1 is consistent with rounding if the absolute difference is at most half that quantum; either tie direction is accepted.",
              "limitations": ["Rounding consistency does not prove how the CSV was produced.",
                              "This does not verify candidate exporter compatibility."],
              "input_modified": False, "model_inference_performed": False}
    out = args.project_root / "artifacts/exporter_audit" / (
        "subflow_precision_" + datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    out.mkdir(parents=True, exist_ok=False)
    report_path = out / "subflow_precision_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\nSUBFLOW PRECISION SURVEY COMPLETE")
    for result in results:
        print(Path(result["source_csv"]).name, result["counts"])
        for field, stats in result["per_field"].items():
            if set(stats) != {"exact_equal"}:
                print(f"  {field}: {stats}")
    print(f"Report: {report_path}")


if __name__ == "__main__":
    main()

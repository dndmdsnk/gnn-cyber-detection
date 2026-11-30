import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data" / "raw" / "cicids2017" / "extracted"
REPORT_PATH = ROOT / "reports" / "dataset_audit.json"

REQUIRED = ["Source IP", "Destination IP", "Timestamp", "Label"]
NUMERIC = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
]


def audit_file(path):
    labels = Counter()
    missing = Counter()
    invalid_numeric = Counter()
    infinite_numeric = Counter()
    negative_numeric = Counter()
    rows = 0

    for chunk in pd.read_csv(
        path,
        chunksize=20_000,
        dtype=str,
          encoding=(
            "cp1252"
            if path.name == "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
            else "utf-8-sig"
        ),
        keep_default_na=False,
    ):
        chunk.columns = chunk.columns.str.strip()

        absent = set(REQUIRED + NUMERIC) - set(chunk.columns)
        if absent:
            raise ValueError(f"{path.name}: missing columns {sorted(absent)}")

        rows += len(chunk)

        # Count empty cells and explicit missing-value markers.
        cleaned = chunk.apply(lambda column: column.str.strip())
        missing_mask = cleaned.apply(
            lambda column: column.str.lower().isin(
                ["", "nan", "na", "n/a", "null", "none"]
            )
        )
        missing.update({
            column: int(count)
            for column, count in missing_mask.sum().items()
            if count
        })

        label_values = cleaned["Label"].mask(
            missing_mask["Label"], "<MISSING>"
        )
        labels.update(label_values.value_counts().to_dict())

        # Audit selected measurements; do not replace or remove values.
        for column in NUMERIC:
            values = pd.to_numeric(cleaned[column], errors="coerce")
            invalid_numeric[column] += int(
                (values.isna() & ~missing_mask[column]).sum()
            )
            infinite_numeric[column] += int(np.isinf(values).sum())
            negative_numeric[column] += int(
                ((values < 0) & np.isfinite(values)).sum()
            )

    assert sum(labels.values()) == rows, "Label counts do not match rows"

    return {
        "file": path.name,
        "rows": rows,
        "label_counts": dict(labels),
        "missing_values_by_column": dict(missing),
        "invalid_nonmissing_numeric": dict(invalid_numeric),
        "infinite_numeric": dict(infinite_numeric),
        "negative_finite_numeric": dict(negative_numeric),
    }


def main():
    files = sorted(DATA_DIR.rglob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CSV files found in {DATA_DIR}")

    results = []
    total_labels = Counter()

    for index, path in enumerate(files, start=1):
        print(f"[{index}/{len(files)}] Reading {path.name}", flush=True)
        result = audit_file(path)
        results.append(result)
        total_labels.update(result["label_counts"])
        print(f"  Rows: {result['rows']:,}", flush=True)

    report = {
        "file_count": len(files),
        "total_rows": sum(item["rows"] for item in results),
        "total_label_counts": dict(total_labels),
        "numeric_columns_checked": NUMERIC,
        "files": results,
    }

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print(f"\nTOTAL ROWS: {report['total_rows']:,}")
    print("\nFULL DATASET LABEL COUNTS:")
    for label, count in total_labels.most_common():
        print(f"  {label}: {count:,}")

    print(f"\nReport saved: {REPORT_PATH}")


if __name__ == "__main__":
    main()
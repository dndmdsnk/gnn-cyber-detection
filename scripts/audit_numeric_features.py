import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data/interim/cicids2017"
REPORT_PATH = ROOT / "reports/numeric_features_audit.json"

NON_FEATURES = {
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
    "Label",
    "source_file",
    "source_record",
    "timestamp_interpreted",
    "timestamp_shifted_12h",
}
MARKERS = {"", "nan", "na", "n/a", "null", "none"}


def main():
    files = sorted(DATA_DIR.glob("*.csv"))
    if len(files) != 8:
        raise ValueError(f"Expected 8 intermediate files; found {len(files)}")

    statistics = {}
    expected_columns = None
    rows = 0
    header_comparison = Counter()
    examples = []

    for index, path in enumerate(files, start=1):
        print(f"[{index}/8] Checking {path.name}", flush=True)

        for chunk in pd.read_csv(
            path,
            chunksize=20_000,
            dtype=str,
            encoding="utf-8",
            keep_default_na=False,
        ):
            chunk.columns = chunk.columns.str.strip()
            if not chunk.columns.is_unique:
                raise ValueError(f"Duplicate column names: {path.name}")

            columns = list(chunk.columns)
            if expected_columns is None:
                expected_columns = columns
            elif columns != expected_columns:
                raise ValueError(f"Column layout differs: {path.name}")

            rows += len(chunk)
            numeric_columns = [
                column for column in columns if column not in NON_FEATURES
            ]

            for column in numeric_columns:
                raw = chunk[column].str.strip()
                missing = raw.str.lower().isin(MARKERS)
                values = pd.to_numeric(raw, errors="coerce")
                invalid = values.isna() & ~missing
                finite = pd.Series(
                    np.isfinite(values), index=values.index
                )
                negative = finite & values.lt(0)

                if column not in statistics:
                    statistics[column] = {
                        "missing": 0,
                        "invalid_nonmissing": 0,
                        "positive_infinity": 0,
                        "negative_infinity": 0,
                        "negative_finite": 0,
                        "finite_count": 0,
                        "finite_min": None,
                        "finite_max": None,
                    }

                item = statistics[column]
                item["missing"] += int(missing.sum())
                item["invalid_nonmissing"] += int(invalid.sum())
                item["positive_infinity"] += int(values.eq(np.inf).sum())
                item["negative_infinity"] += int(values.eq(-np.inf).sum())
                item["negative_finite"] += int(negative.sum())
                item["finite_count"] += int(finite.sum())

                if finite.any():
                    minimum = float(values.loc[finite].min())
                    maximum = float(values.loc[finite].max())
                    item["finite_min"] = (
                        minimum if item["finite_min"] is None
                        else min(item["finite_min"], minimum)
                    )
                    item["finite_max"] = (
                        maximum if item["finite_max"] is None
                        else max(item["finite_max"], maximum)
                    )

                # Keep a bounded sample of nonnumeric and negative values.
                problem = invalid | negative
                if problem.any() and len(examples) < 30:
                    for row_index in chunk.index[problem][
                        :30 - len(examples)
                    ]:
                        examples.append({
                            "source_file": chunk.at[row_index, "source_file"],
                            "source_record": chunk.at[row_index, "source_record"],
                            "column": column,
                            "value": raw.loc[row_index],
                        })

            first = "Fwd Header Length"
            second = "Fwd Header Length.1"
            if first in columns and second in columns:
                left = pd.to_numeric(chunk[first], errors="coerce")
                right = pd.to_numeric(chunk[second], errors="coerce")
                comparable = (
                    np.isfinite(left) & np.isfinite(right)
                )
                header_comparison["rows_checked"] += len(chunk)
                header_comparison["both_finite"] += int(comparable.sum())
                header_comparison["equal_finite"] += int(
                    (comparable & left.eq(right)).sum()
                )
                header_comparison["different_finite"] += int(
                    (comparable & left.ne(right)).sum()
                )
                header_comparison["not_comparable"] += int(
                    (~comparable).sum()
                )

    if rows != 2_830_743:
        raise ValueError(f"Unexpected intermediate row count: {rows:,}")

    for column, item in statistics.items():
        accounted = sum(item[key] for key in (
            "missing",
            "invalid_nonmissing",
            "positive_infinity",
            "negative_infinity",
            "finite_count",
        ))
        if accounted != rows:
            raise ValueError(f"Numeric accounting mismatch: {column}")

    report = {
        "total_rows": rows,
        "numeric_columns_checked": len(statistics),
        "columns": statistics,
        "forward_header_comparison": dict(header_comparison),
        "problem_examples": examples,
    }

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(
        json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False),
        encoding="utf-8",
    )

    print(f"\nRows checked: {rows:,}")
    print(f"Numeric columns checked: {len(statistics)}")
    print("\nColumns with missing, invalid, infinite, or negative values:")

    problem_keys = (
        "missing", "invalid_nonmissing", "positive_infinity",
        "negative_infinity", "negative_finite",
    )
    for column, item in statistics.items():
        problems = {key: item[key] for key in problem_keys if item[key]}
        if problems:
            print(f"  {column}: {problems}")

    print("\nForward-header comparison:")
    print(json.dumps(dict(header_comparison), indent=2))
    print(f"\nReport saved: {REPORT_PATH}")


if __name__ == "__main__":
    main()
import json
from collections import Counter
from pathlib import Path

import pandas as pd

from audit_graph_fields import EXPECTED_DATES
from check_attack_times import parse_times


ROOT = Path(__file__).resolve().parents[1]
INPUT_DIR = ROOT / "data/raw/cicids2017/extracted"
OUTPUT_DIR = ROOT / "data/interim/cicids2017"
REPORT_PATH = ROOT / "reports/intermediate_preparation.json"

MARKERS = {"", "nan", "na", "n/a", "null", "none"}
ADDED_COLUMNS = {
    "source_file",
    "source_record",
    "timestamp_interpreted",
    "timestamp_shifted_12h",
}


def prepare_file(path):
    encoding = "cp1252" if "WebAttacks" in path.name else "utf-8-sig"
    destination = OUTPUT_DIR / path.name
    temporary = destination.with_suffix(".csv.partial")
    expected_date = EXPECTED_DATES[path.name.split("-")[0]]

    counts = Counter({
        "input_rows": 0,
        "empty_rows_removed": 0,
        "output_rows": 0,
        "timestamps_shifted": 0,
    })
    labels = Counter()
    hours = Counter()
    offset = 0
    first_write = True

    # Write a fresh temporary output on each run.
    with temporary.open("w", encoding="utf-8", newline="") as handle:
        for chunk in pd.read_csv(
            path,
            chunksize=20_000,
            dtype=str,
            encoding=encoding,
            keep_default_na=False,
        ):
            chunk.columns = chunk.columns.str.strip()
            if not chunk.columns.is_unique:
                raise ValueError(f"Duplicate column names: {path.name}")
            if ADDED_COLUMNS.intersection(chunk.columns):
                raise ValueError(f"Metadata column collision: {path.name}")

            counts["input_rows"] += len(chunk)

            # IDs count parsed data records, starting at 1, before filtering.
            record_ids = pd.Series(
                range(offset + 1, offset + len(chunk) + 1),
                index=chunk.index,
            )
            offset += len(chunk)

            cleaned = chunk.apply(lambda column: column.str.strip())
            missing = cleaned.apply(
                lambda column: column.str.lower().isin(MARKERS)
            )
            empty = missing.all(axis=1)
            counts["empty_rows_removed"] += int(empty.sum())

            # Keep original cell contents in the intermediate output.
            kept = chunk.loc[~empty].copy()
            checked = cleaned.loc[~empty]
            if kept.empty:
                continue

            if checked["Label"].str.lower().isin(MARKERS).any():
                raise ValueError(f"Nonempty row with missing label: {path.name}")

            parsed = parse_times(checked["Timestamp"])
            if parsed.isna().any():
                raise ValueError(f"Unparsed timestamps: {path.name}")
            if not parsed.dt.strftime("%Y-%m-%d").eq(expected_date).all():
                raise ValueError(f"Unexpected calendar date: {path.name}")
            if not parsed.dt.hour.isin([1, 2, 3, 4, 5, 8, 9, 10, 11, 12]).all():
                raise ValueError(f"Unexpected recorded hour: {path.name}")

            shifted = parsed.dt.hour.between(1, 5)
            interpreted = parsed + pd.to_timedelta(
                shifted.astype(int) * 12, unit="h"
            )

            kept["source_file"] = path.name
            kept["source_record"] = record_ids.loc[kept.index]
            kept["timestamp_interpreted"] = interpreted
            kept["timestamp_shifted_12h"] = shifted

            kept.to_csv(
                handle,
                index=False,
                header=first_write,
            )
            first_write = False

            counts["output_rows"] += len(kept)
            counts["timestamps_shifted"] += int(shifted.sum())
            labels.update(checked["Label"].value_counts().to_dict())
            hours.update(
                interpreted.dt.strftime("%H").value_counts().to_dict()
            )

    assert counts["input_rows"] == (
        counts["empty_rows_removed"] + counts["output_rows"]
    )
    assert sum(labels.values()) == counts["output_rows"]

    # Replace only the generated intermediate file after successful processing.
    temporary.replace(destination)

    return {
        "file": path.name,
        "encoding_used": encoding,
        "counts": dict(counts),
        "label_counts": dict(labels),
        "interpreted_hours": dict(sorted(hours.items())),
    }


def main():
    files = sorted(INPUT_DIR.rglob("*.csv"))
    if len(files) != 8:
        raise ValueError(f"Expected 8 source files; found {len(files)}")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    results = []

    for index, path in enumerate(files, start=1):
        print(f"[{index}/8] Preparing {path.name}", flush=True)
        result = prepare_file(path)
        results.append(result)
        print(result["counts"], flush=True)

    total_output = sum(r["counts"]["output_rows"] for r in results)
    total_removed = sum(r["counts"]["empty_rows_removed"] for r in results)

    if total_output != 2_830_743 or total_removed != 288_602:
        raise ValueError(
            f"Counts differ from the audit: output={total_output}, "
            f"removed={total_removed}. Inspect before continuing."
        )

    report = {
        "timestamp_rule": (
            "Dataset-specific inference: add 12 hours to recorded hours "
            "01-05; preserve 08-12. No timezone assigned."
        ),
        "source_record_definition": (
            "1-based parsed data-record position before empty-row filtering; "
            "not a physical file line number."
        ),
        "total_output_rows": total_output,
        "total_empty_rows_removed": total_removed,
        "files": results,
    }

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"\nOutput rows: {total_output:,}")
    print(f"Empty rows removed: {total_removed:,}")
    print(f"Report saved: {REPORT_PATH}")


if __name__ == "__main__":
    main()
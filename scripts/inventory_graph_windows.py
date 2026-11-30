import json
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
INPUT_DIR = ROOT / "data/interim/cicids2017"
REPORT_DIR = ROOT / "reports"

WINDOW_SIZE = "5min"
CSV_PATH = REPORT_DIR / "graph_window_label_counts.csv"
JSON_PATH = REPORT_DIR / "graph_window_inventory.json"


def main():
    files = sorted(INPUT_DIR.glob("*.csv"))
    if len(files) != 8:
        raise ValueError(f"Expected 8 files; found {len(files)}")

    partial_counts = []
    total_rows = 0

    for index, path in enumerate(files, start=1):
        print(f"[{index}/8] Reading {path.name}", flush=True)

        for chunk in pd.read_csv(
            path,
            usecols=["timestamp_interpreted", "Label"],
            chunksize=20_000,
            dtype=str,
            encoding="utf-8",
            keep_default_na=False,
        ):
            timestamps = pd.to_datetime(
                chunk["timestamp_interpreted"],
                format="ISO8601",
                errors="raise",
            )
            if timestamps.isna().any():
                raise ValueError(f"Missing timestamp: {path.name}")

            labels = chunk["Label"].str.strip()
            if labels.eq("").any():
                raise ValueError(f"Empty label: {path.name}")

            frame = pd.DataFrame({
                "window_start": timestamps.dt.floor(WINDOW_SIZE),
                "label": labels,
            })

            counts = (
                frame.groupby(["window_start", "label"])
                .size()
                .rename("rows")
                .reset_index()
            )
            partial_counts.append(counts)
            total_rows += len(chunk)

    if total_rows != 2_830_743:
        raise ValueError(f"Unexpected row count: {total_rows:,}")

    inventory = (
        pd.concat(partial_counts, ignore_index=True)
        .groupby(["window_start", "label"], as_index=False)["rows"]
        .sum()
        .sort_values(["window_start", "label"])
    )

    if int(inventory["rows"].sum()) != total_rows:
        raise ValueError("Window accounting does not match input rows")

    window_totals = inventory.groupby("window_start")["rows"].sum()

    daily = []
    for date, group in inventory.groupby(
        inventory["window_start"].dt.strftime("%Y-%m-%d")
    ):
        daily.append({
            "date": date,
            "rows": int(group["rows"].sum()),
            "nonempty_windows": int(group["window_start"].nunique()),
            "label_counts": {
                label: int(count)
                for label, count in
                group.groupby("label")["rows"].sum().items()
            },
        })

    report = {
        "total_rows": total_rows,
        "window_minutes": 5,
        "window_definition": (
            "Non-overlapping intervals [start, start + 5 minutes), "
            "using timestamp_interpreted. Empty windows not included."
        ),
        "nonempty_windows": int(len(window_totals)),
        "minimum_rows_per_window": int(window_totals.min()),
        "median_rows_per_window": float(window_totals.median()),
        "maximum_rows_per_window": int(window_totals.max()),
        "daily": daily,
        "note": (
            "Inventory only: no graph construction, splitting, "
            "deduplication, imputation, or scaling performed."
        ),
    }

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    inventory.to_csv(CSV_PATH, index=False)
    JSON_PATH.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nWindow counts saved: {CSV_PATH}")
    print(f"Summary saved: {JSON_PATH}")


if __name__ == "__main__":
    main()
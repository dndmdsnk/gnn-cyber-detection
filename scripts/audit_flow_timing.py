import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
INPUT_DIR = ROOT / "data/interim/cicids2017"
OUTPUT = ROOT / "reports/flow_timing_audit.json"

USECOLS = [
    "Timestamp",
    "timestamp_interpreted",
    "Flow Duration",
    "Label",
]


def main():
    files = sorted(INPUT_DIR.glob("*.csv"))
    if len(files) != 8:
        raise ValueError(f"Expected 8 files; found {len(files)}")

    totals = Counter()
    invalid_labels = Counter()
    results = []

    for index, path in enumerate(files, start=1):
        print(f"[{index}/8] Checking {path.name}", flush=True)
        counts = Counter()

        for chunk in pd.read_csv(
            path,
            usecols=USECOLS,
            chunksize=20_000,
            dtype=str,
            encoding="utf-8",
            keep_default_na=False,
        ):
            start = pd.to_datetime(
                chunk["timestamp_interpreted"],
                format="ISO8601",
                errors="raise",
            )
            if start.isna().any():
                raise ValueError(f"Missing interpreted time: {path.name}")

            duration = pd.to_numeric(
                chunk["Flow Duration"].str.strip(),
                errors="coerce",
            )
            valid = (
                duration.notna()
                & np.isfinite(duration)
                & duration.ge(0)
            )

            counts["input_rows"] += len(chunk)
            counts["invalid_duration_rows"] += int((~valid).sum())
            counts["valid_duration_rows"] += int(valid.sum())

            invalid_labels.update(
                chunk.loc[~valid, "Label"]
                .str.strip()
                .value_counts()
                .to_dict()
            )

            starts = start.loc[valid]
            durations = duration.loc[valid]
            end_estimate = starts + pd.to_timedelta(
                durations, unit="us"
            )

            # Detect original timestamps that provide minutes only.
            minute_only = (
                chunk.loc[valid, "Timestamp"]
                .str.strip()
                .str.fullmatch(
                    r"\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}"
                )
            )

            end_scenario = end_estimate + pd.to_timedelta(
                minute_only.astype(int) * 60, unit="s"
            )
            window_end = (
                starts.dt.floor("5min") + pd.Timedelta(minutes=5)
            )

            counts["minute_only_timestamp_rows"] += int(
                minute_only.sum()
            )
            counts["end_at_or_after_start_window_end"] += int(
                end_estimate.ge(window_end).sum()
            )
            counts["uncertainty_scenario_at_or_after_window_end"] += int(
                end_scenario.ge(window_end).sum()
            )
            counts["estimated_end_on_different_date"] += int(
                end_estimate.dt.normalize()
                .ne(starts.dt.normalize())
                .sum()
            )
            counts["uncertainty_scenario_on_different_date"] += int(
                end_scenario.dt.normalize()
                .ne(starts.dt.normalize())
                .sum()
            )

        if counts["input_rows"] != (
            counts["valid_duration_rows"]
            + counts["invalid_duration_rows"]
        ):
            raise ValueError(f"Row accounting failed: {path.name}")

        totals.update(counts)
        results.append({"file": path.name, "counts": dict(counts)})
        print(dict(counts), flush=True)

    if totals["input_rows"] != 2_830_743:
        raise ValueError("Input count differs from the completed audit")

    report = {
        "totals": dict(totals),
        "invalid_duration_label_counts": dict(invalid_labels),
        "files": results,
        "assumptions": [
            "Interpreted Timestamp is treated as flow start.",
            "Flow Duration is measured in microseconds.",
            "Start plus duration estimates last-packet time.",
            "For minute-only timestamps, an additional 60 seconds "
            "is examined as an uncertainty scenario.",
            "Actual exporter delay is unknown.",
        ],
        "rows_removed": 0,
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print("\nTOTALS:")
    print(json.dumps(dict(totals), indent=2))
    print(f"\nReport saved: {OUTPUT}")


if __name__ == "__main__":
    main()
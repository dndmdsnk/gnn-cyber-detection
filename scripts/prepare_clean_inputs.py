import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

from audit_numeric_features import NON_FEATURES
from create_split_manifest import DAY_SPLIT


ROOT = Path(__file__).resolve().parents[1]
INPUT_DIR = ROOT / "data/interim/cicids2017"
OUTPUT_DIR = ROOT / "data/processed/cicids2017/clean_inputs"
QUARANTINE_DIR = ROOT / "data/quarantine/cicids2017"
SPLIT_DIR = ROOT / "data/splits/cicids2017"
REPORT_PATH = ROOT / "reports/clean_inputs_preparation.json"

ADDED = {
    "simulated_completion_time",
    "window_start",
    "window_end",
    "split",
    "target_binary",
}


def main():
    files = sorted(INPUT_DIR.glob("*.csv"))
    if len(files) != 8:
        raise ValueError(f"Expected 8 files; found {len(files)}")

    for directory in (OUTPUT_DIR, QUARANTINE_DIR, SPLIT_DIR):
        directory.mkdir(parents=True, exist_ok=True)

    totals = Counter()
    split_rows = Counter()
    quarantined_labels = Counter()
    replacements = Counter()
    windows = Counter()

    for index, path in enumerate(files, start=1):
        print(f"[{index}/8] Preparing {path.name}", flush=True)

        output = OUTPUT_DIR / path.name
        quarantine = QUARANTINE_DIR / path.name
        output_temp = output.with_suffix(".csv.partial")
        quarantine_temp = quarantine.with_suffix(".csv.partial")

        first = True

        with (
            output_temp.open("w", encoding="utf-8", newline="") as out,
            quarantine_temp.open(
                "w", encoding="utf-8", newline=""
            ) as rejected,
        ):
            for chunk in pd.read_csv(
                path,
                chunksize=20_000,
                dtype=str,
                encoding="utf-8",
                keep_default_na=False,
            ):
                chunk.columns = chunk.columns.str.strip()
                if not chunk.columns.is_unique:
                    raise ValueError(f"Duplicate columns: {path.name}")
                if ADDED.intersection(chunk.columns):
                    raise ValueError(f"Metadata collision: {path.name}")

                totals["input_rows"] += len(chunk)

                duration = pd.to_numeric(
                    chunk["Flow Duration"].str.strip(),
                    errors="coerce",
                )
                valid = (
                    duration.notna()
                    & np.isfinite(duration)
                    & duration.ge(0)
                )

                bad = chunk.loc[~valid].copy()
                bad["quarantine_reason"] = "invalid_flow_duration"
                bad.to_csv(rejected, index=False, header=first)
                quarantined_labels.update(
                    bad["Label"].str.strip().value_counts().to_dict()
                )
                totals["quarantined_rows"] += len(bad)

                kept = chunk.loc[valid].copy()
                kept["Label"] = kept["Label"].str.strip()

                start = pd.to_datetime(
                    kept["timestamp_interpreted"],
                    format="ISO8601",
                    errors="raise",
                )
                if start.isna().any():
                    raise ValueError(f"Missing timestamp: {path.name}")

                minute_only = (
                    kept["Timestamp"].str.strip().str.fullmatch(
                        r"\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}"
                    )
                )

                completion = (
                    start
                    + pd.to_timedelta(duration.loc[valid], unit="us")
                    + pd.to_timedelta(
                        minute_only.astype(int) * 60, unit="s"
                    )
                )

                if completion.dt.normalize().ne(
                    start.dt.normalize()
                ).any():
                    raise ValueError(f"Completion date changed: {path.name}")

                kept = kept.drop(columns=["Fwd Header Length.1"])
                numeric_columns = [
                    column for column in kept.columns
                    if column not in NON_FEATURES
                ]

                # All retained numerical measurements are expected
                # to be nonnegative. This also masks window-byte -1.
                for column in numeric_columns:
                    values = pd.to_numeric(
                        kept[column].str.strip(), errors="coerce"
                    )
                    unusable = ~np.isfinite(values) | values.lt(0)
                    replacements[column] += int(unusable.sum())
                    kept[column] = values.mask(unusable)

                kept["simulated_completion_time"] = completion
                kept["window_start"] = completion.dt.floor("5min")
                kept["window_end"] = (
                    kept["window_start"] + pd.Timedelta(minutes=5)
                )
                kept["split"] = (
                    start.dt.strftime("%Y-%m-%d").map(DAY_SPLIT)
                )
                if kept["split"].isna().any():
                    raise ValueError(f"Unexpected split date: {path.name}")

                kept["target_binary"] = (
                    kept["Label"].ne("BENIGN").astype("int8")
                )

                kept.to_csv(out, index=False, header=first, na_rep="")
                first = False

                totals["output_rows"] += len(kept)
                split_rows.update(kept["split"].value_counts().to_dict())

                grouped = kept.groupby(
                    ["split", "window_start"]
                ).size()
                windows.update({
                    key: int(number)
                    for key, number in grouped.items()
                })

        output_temp.replace(output)
        quarantine_temp.replace(quarantine)

    expected_splits = {
        "train": 1_668_477,
        "validation": 458_953,
        "test": 703_198,
    }
    if (
        totals["input_rows"] != 2_830_743
        or totals["quarantined_rows"] != 115
        or totals["output_rows"] != 2_830_628
        or dict(split_rows) != expected_splits
        or dict(quarantined_labels) != {"BENIGN": 115}
    ):
        raise ValueError("Counts differ from the completed audits")

    manifest = pd.DataFrame([
        {
            "split": split,
            "window_start": window,
            "window_end": window + pd.Timedelta(minutes=5),
            "rows": number,
        }
        for (split, window), number in sorted(windows.items())
    ])
    manifest.to_csv(
        SPLIT_DIR / "completion_window_manifest.csv", index=False
    )

    report = {
        "totals": dict(totals),
        "split_rows": dict(split_rows),
        "quarantined_label_counts": dict(quarantined_labels),
        "numerical_cells_missing_after_cleaning": dict(replacements),
        "completion_windows_by_split": {
            split: int(number)
            for split, number in
            manifest.groupby("split").size().items()
        },
        "timing_assumption": (
            "Interpreted start + duration in microseconds; "
            "add 60 seconds for original minute-only timestamps. "
            "Actual exporter delay is unknown."
        ),
        "imputation_fitted": False,
        "scaling_fitted": False,
        "duplicate_records_removed": 0,
    }

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nReport saved: {REPORT_PATH}")


if __name__ == "__main__":
    main()
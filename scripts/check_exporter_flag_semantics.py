import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
CLEAN_DIR = ROOT / "data/processed/cicids2017/clean_inputs"

FLAGS = [
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
]


def new_statistics():
    return {
        name: {
            "minimum": None,
            "maximum": None,
            "nonbinary_rows": 0,
            "missing_or_nonfinite_rows": 0,
        }
        for name in FLAGS
    }


def update_statistics(frame, statistics):
    for name in FLAGS:
        values = pd.to_numeric(
            frame[name], errors="raise"
        ).to_numpy(dtype=np.float64)

        finite = np.isfinite(values)
        observed = values[finite]
        entry = statistics[name]

        entry["missing_or_nonfinite_rows"] += int(
            (~finite).sum()
        )

        entry["nonbinary_rows"] += int(
            (~np.isin(observed, [0, 1])).sum()
        )

        if observed.size:
            minimum = float(observed.min())
            maximum = float(observed.max())

            entry["minimum"] = (
                minimum
                if entry["minimum"] is None
                else min(entry["minimum"], minimum)
            )

            entry["maximum"] = (
                maximum
                if entry["maximum"] is None
                else max(entry["maximum"], maximum)
            )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--export-csv", type=Path, required=True)
    args = parser.parse_args()

    export_path = (ROOT / args.export_csv).resolve()

    training_statistics = new_statistics()
    training_rows = 0
    training_files = []

    for path in sorted(CLEAN_DIR.glob("*.csv")):
        first = pd.read_csv(
            path,
            usecols=["split"],
            nrows=1,
            dtype=str,
            keep_default_na=False,
        )

        if first.empty or first["split"].iloc[0] != "train":
            continue

        print(f"Inspecting training flags: {path.name}", flush=True)
        training_files.append(path.name)

        for chunk in pd.read_csv(
            path,
            usecols=["split", *FLAGS],
            chunksize=20_000,
            dtype=str,
            keep_default_na=False,
        ):
            if not chunk["split"].eq("train").all():
                raise ValueError(
                    f"Mixed splits in training file: {path.name}"
                )

            training_rows += len(chunk)
            update_statistics(chunk, training_statistics)

    if training_rows != 1_668_477:
        raise ValueError(
            f"Unexpected training row count: {training_rows}"
        )

    exported = pd.read_csv(
        export_path,
        dtype=str,
        keep_default_na=False,
    )

    # Exporter and dataset use different names for this column.
    exported = exported.rename(
        columns={"CWR Flag Count": "CWE Flag Count"}
    )

    if not exported.columns.is_unique:
        raise ValueError("Duplicate columns after flag-name mapping")

    missing = sorted(set(FLAGS) - set(exported.columns))
    if missing:
        raise ValueError(f"Missing exporter flags: {missing}")

    export_statistics = new_statistics()
    update_statistics(exported, export_statistics)

    mismatches = [
        name
        for name in FLAGS
        if (
            training_statistics[name]["nonbinary_rows"] == 0
            and training_statistics[name][
                "missing_or_nonfinite_rows"
            ] == 0
            and export_statistics[name]["nonbinary_rows"] > 0
        )
    ]

    report = {
        "status": "inspection_complete",
        "training_rows": training_rows,
        "training_files": training_files,
        "export_rows": len(exported),
        "training_flag_statistics": training_statistics,
        "export_flag_statistics": export_statistics,
        "binary_training_flags_with_nonbinary_export": mismatches,
        "automatic_flag_conversion_performed": False,
        "model_inference_performed": False,
        "existing_files_modified": False,
    }

    print("\nFLAG SEMANTICS INSPECTION COMPLETE")
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
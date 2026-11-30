"""Clean a label-free CICIDS2017 intermediate window without refitting.

Place this file in the project's scripts directory. This is dataset replay,
not a live-exporter adapter: timestamp_interpreted must already exist.
"""

import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

import numpy as np
import pandas as pd

from transform_numeric_features import transform


ROOT = Path(__file__).resolve().parents[1]
PARAMETERS = ROOT / "artifacts/preprocessing/numeric_preprocessor.json"
ENDPOINTS = ["Source IP", "Destination IP"]
TRANSPORT = ["Source Port", "Destination Port", "Protocol"]
PROVENANCE = ["source_file", "source_record"]
TIMESTAMPS = ["Timestamp", "timestamp_interpreted"]


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def integer_values(series, name, low, high=None):
    values = pd.to_numeric(series, errors="raise").to_numpy(dtype=np.float64)
    bad = ~np.isfinite(values) | (values != np.floor(values)) | (values < low)
    if high is not None:
        bad |= values > high
    if bad.any():
        raise ValueError(f"Invalid integer metadata: {name}")
    return values.astype(np.int64)


def clean_intermediate(frame, config):
    """Return clean records, rejected provenance, and replacement counts.

    The input is already timestamp-interpreted CICIDS2017 data. No Label,
    target_binary, or split column is read or required.
    """
    required = list(dict.fromkeys(
        config["input_features"] + ENDPOINTS + TRANSPORT
        + PROVENANCE + TIMESTAMPS
    ))
    if not frame.columns.is_unique:
        raise ValueError("Duplicate input column names")
    missing = sorted(set(required) - set(frame.columns))
    if missing:
        raise ValueError(f"Missing intermediate columns: {missing}")

    # Drop every unneeded field before further processing.
    frame = frame.loc[:, required].copy()
    duration = pd.to_numeric(
        frame["Flow Duration"].astype(str).str.strip(), errors="coerce"
    )
    valid = duration.notna() & np.isfinite(duration) & duration.ge(0)

    rejected = frame.loc[~valid, PROVENANCE + ["Flow Duration"]].copy()
    rejected["quarantine_reason"] = "invalid_flow_duration"
    kept = frame.loc[valid].copy()
    if kept.empty:
        for column in ["simulated_completion_time", "window_start", "window_end"]:
            kept[column] = pd.Series(index=kept.index, dtype=str)
        return kept, rejected, Counter()

    start = pd.to_datetime(
        kept["timestamp_interpreted"], format="ISO8601", errors="raise"
    )
    if start.isna().any() or start.dt.tz is not None:
        raise ValueError("Expected nonmissing, timezone-unassigned dataset times")
    minute_only = kept["Timestamp"].str.strip().str.fullmatch(
        r"\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}"
    )
    completion = (
        start + pd.to_timedelta(duration.loc[valid], unit="us")
        + pd.to_timedelta(minute_only.astype(int) * 60, unit="s")
    )
    if completion.dt.normalize().ne(start.dt.normalize()).any():
        raise ValueError("Simulated completion changed the dataset date")

    replacements = Counter()
    for column in config["input_features"]:
        values = pd.to_numeric(
            kept[column].astype(str).str.strip(), errors="coerce"
        )
        unusable = ~np.isfinite(values) | values.lt(0)
        replacements[column] = int(unusable.sum())
        kept[column] = values.mask(unusable)

    for column in TRANSPORT:
        high = 255 if column == "Protocol" else 65535
        kept[column] = integer_values(kept[column], column, 0, high)
    kept["source_record"] = integer_values(
        kept["source_record"], "source_record", 1
    )
    if kept["source_file"].eq("").any():
        raise ValueError("Missing source_file")
    for column in ENDPOINTS:
        for value in kept[column].unique():
            if value != value.strip():
                raise ValueError(f"Unexpected whitespace in {column}")
            ip_address(value)

    kept["simulated_completion_time"] = completion
    kept["window_start"] = completion.dt.floor("5min")
    kept["window_end"] = kept["window_start"] + pd.Timedelta(minutes=5)
    return kept, rejected, replacements


def align_by_provenance(frame):
    frame = frame.copy()
    frame["source_record"] = integer_values(
        frame["source_record"], "source_record", 1
    )
    if frame.duplicated(PROVENANCE).any():
        raise ValueError("Repeated source_file/source_record provenance")
    return frame.set_index(PROVENANCE).sort_index()


def compare_clean_window(current, reference, config):
    current = align_by_provenance(current)
    reference = align_by_provenance(reference)
    if not current.index.equals(reference.index):
        raise ValueError("Window flow records differ from the verified CSV")
    for column in ENDPOINTS + ["window_start", "window_end"]:
        if not np.array_equal(current[column], reference[column]):
            raise ValueError(f"Window metadata mismatch: {column}")
    for column in TRANSPORT:
        high = 255 if column == "Protocol" else 65535
        a = integer_values(current[column], column, 0, high)
        b = integer_values(reference[column], column, 0, high)
        if not np.array_equal(a, b):
            raise ValueError(f"Transport metadata mismatch: {column}")
    a = transform(current, config)
    b = transform(reference, config)
    np.testing.assert_allclose(a, b, rtol=1e-6, atol=1e-6)
    return float(np.max(np.abs(a.astype(np.float64) - b)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path,
                        default=Path("data/interim/cicids2017"))
    parser.add_argument("--reference-dir", type=Path, required=True)
    parser.add_argument("--window-start", default="2017-07-06 09:20:00")
    args = parser.parse_args()
    input_dir = (ROOT / args.input_dir).resolve()
    reference_dir = (ROOT / args.reference_dir).resolve()
    start = datetime.strptime(args.window_start, "%Y-%m-%d %H:%M:%S")
    if start.second or start.minute % 5:
        raise ValueError("Expected a five-minute window boundary")
    end = start + timedelta(minutes=5)

    config = json.loads(PARAMETERS.read_text(encoding="utf-8"))
    summary = json.loads((reference_dir / "summary.json").read_text(encoding="utf-8"))
    if config["fitted_split"] != "train" or config["output_feature_count"] != 75:
        raise ValueError("Unexpected frozen preprocessor")
    if summary["status"] != "passed":
        raise ValueError("Reference CSV inference did not pass")
    if summary["preprocessor_sha256"] != file_hash(PARAMETERS):
        raise ValueError("Preprocessor differs from verified CSV inference")
    if summary["window_start"] != str(start) or summary["window_end"] != str(end):
        raise ValueError("Reference window differs from requested window")
    reference_path = reference_dir / "input_flows.csv"
    if summary["input_csv_sha256"] != file_hash(reference_path):
        raise ValueError("Verified reference CSV has changed")
    required = set(config["input_features"] + ENDPOINTS + TRANSPORT
                   + PROVENANCE + TIMESTAMPS)
    paths = sorted(input_dir.glob("*.csv"))
    if len(paths) != 8:
        raise ValueError(f"Expected eight intermediate CSVs, found {len(paths)}")

    totals, replacements = Counter(), Counter()
    selected, rejected_parts = [], []
    for index, path in enumerate(paths, 1):
        print(f"Cleaning intermediate CSV {index}/8: {path.name}", flush=True)
        for frame in pd.read_csv(
            path, chunksize=20_000, dtype=str, encoding="utf-8",
            keep_default_na=False, usecols=lambda column: column.strip() in required,
        ):
            frame.columns = frame.columns.str.strip()
            clean, rejected, counts = clean_intermediate(frame, config)
            totals["input_rows"] += len(frame)
            totals["quarantined_rows"] += len(rejected)
            totals["valid_rows"] += len(clean)
            replacements.update(counts)
            if not rejected.empty:
                rejected_parts.append(rejected)
            match = clean.loc[clean["window_start"].eq(pd.Timestamp(start))]
            if not match.empty:
                selected.append(match)
    if dict(totals) != {
        "input_rows": 2_830_743, "quarantined_rows": 115, "valid_rows": 2_830_628
    }:
        raise ValueError(f"Dataset cleaning totals changed: {dict(totals)}")
    if not selected:
        raise ValueError("Requested window contains no valid flows")

    window = pd.concat(selected, ignore_index=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    destination = ROOT / "artifacts/inference_inputs" / f"cicids_intermediate_{stamp}"
    destination.mkdir(parents=True, exist_ok=False)
    csv_path = destination / "input_flows.csv"
    window.to_csv(csv_path, index=False, encoding="utf-8", na_rep="")
    # Include the CSV serialization round trip in the parity check.
    incoming = pd.read_csv(csv_path, dtype=str, keep_default_na=False)
    reference = pd.read_csv(reference_path, dtype=str, keep_default_na=False)
    if {"Label", "target_binary", "split"} & set(incoming.columns):
        raise ValueError("Unexpected labels in adapter output")
    difference = compare_clean_window(incoming, reference, config)
    if len(incoming) != summary["input_rows"]:
        raise ValueError("Window count differs from reference summary")
    pd.concat(rejected_parts, ignore_index=True).to_csv(
        destination / "quarantined_records.csv", index=False
    )
    report = {
        "status": "passed",
        "mode": "cicids2017_intermediate_replay",
        "totals": dict(totals),
        "window_start": str(start), "window_end": str(end),
        "window_rows": len(incoming),
        "same_flow_records_as_verified_csv": True,
        "transport_and_endpoint_metadata_match": True,
        "maximum_transformed_feature_difference": difference,
        "comparison_rtol": 1e-6, "comparison_atol": 1e-6,
        "preprocessor_sha256": file_hash(PARAMETERS),
        "input_csv_sha256": file_hash(csv_path),
        "numerical_cells_masked": dict(replacements),
        "ground_truth_required": False,
        "preprocessing_refitted": False,
        "model_inference_performed": False,
        "input_csv": str(csv_path),
        "timing_assumption": "Existing timestamp_interpreted + duration in microseconds; +60 seconds for minute-only original timestamps. Exporter delay unknown.",
    }
    (destination / "adapter_report.json").write_text(
        json.dumps(report, indent=2, allow_nan=False), encoding="utf-8"
    )
    print("\nINFERENCE CLEANING ADAPTER CHECK PASSED")
    print(json.dumps({k: v for k, v in report.items() if k != "numerical_cells_masked"}, indent=2))
    print(f"\nReport saved: {destination / 'adapter_report.json'}")


if __name__ == "__main__":
    main()

import json
from pathlib import Path

import numpy as np
import pandas as pd

from audit_numeric_features import NON_FEATURES


ROOT = Path(__file__).resolve().parents[1]
INPUT_DIR = ROOT / "data/processed/cicids2017/clean_inputs"
OUTPUT = ROOT / "artifacts/preprocessing/numeric_preprocessor.json"

METADATA = {
    "simulated_completion_time",
    "window_start",
    "window_end",
    "split",
    "target_binary",
}
SEPARATE_ENCODING = {"Source Port", "Destination Port", "Protocol"}
EXCLUDED = NON_FEATURES | METADATA | SEPARATE_ENCODING


def main():
    files = sorted(INPUT_DIR.glob("*.csv"))
    if len(files) != 8:
        raise ValueError(f"Expected 8 cleaned files; found {len(files)}")

    features = None
    observed = mean = m2 = missing = None
    training_rows = 0

    for index, path in enumerate(files, start=1):
        print(f"[{index}/8] Inspecting {path.name}", flush=True)

        header = list(pd.read_csv(path, nrows=0).columns)
        current_features = [
            column for column in header if column not in EXCLUDED
        ]

        if "Fwd Header Length.1" in header:
            raise ValueError("Redundant header-length column still present")

        if features is None:
            features = current_features
            size = len(features)
            observed = np.zeros(size, dtype=np.int64)
            missing = np.zeros(size, dtype=np.int64)
            mean = np.zeros(size, dtype=np.float64)
            m2 = np.zeros(size, dtype=np.float64)
        elif current_features != features:
            raise ValueError(f"Feature layout differs: {path.name}")

        # Read only the split column first. Nontraining files are
        # excluded before their numerical measurements are read.
        file_splits = set()
        for split_chunk in pd.read_csv(
            path, usecols=["split"], chunksize=20_000
        ):
            if split_chunk["split"].isna().any():
                raise ValueError(f"Missing split: {path.name}")
            file_splits.update(split_chunk["split"].unique())

        if len(file_splits) != 1 or not file_splits <= {
            "train", "validation", "test"
        }:
            raise ValueError(f"Unexpected split layout: {path.name}")

        if file_splits != {"train"}:
            continue

        for chunk in pd.read_csv(
            path,
            usecols=features,
            chunksize=20_000,
            dtype=np.float64,
        ):
            values = chunk[features].to_numpy(dtype=np.float64)

            if np.isinf(values).any() or (values < 0).any():
                raise ValueError(f"Unclean numerical values: {path.name}")

            transformed = np.log1p(values)
            training_rows += len(chunk)

            # Combine batch statistics without retaining all rows.
            for j in range(len(features)):
                column = transformed[:, j]
                available = column[np.isfinite(column)]
                count = len(available)
                missing[j] += len(column) - count

                if count == 0:
                    continue

                batch_mean = float(available.mean())
                batch_m2 = float(
                    np.square(available - batch_mean).sum()
                )

                previous_count = int(observed[j])
                combined_count = previous_count + count
                delta = batch_mean - mean[j]

                m2[j] += (
                    batch_m2
                    + delta * delta
                    * previous_count * count / combined_count
                )
                mean[j] += delta * count / combined_count
                observed[j] = combined_count

    if training_rows != 1_668_477:
        raise ValueError(
            f"Unexpected training count: {training_rows:,}"
        )

    if not np.all(observed + missing == training_rows):
        raise ValueError("Feature row accounting failed")

    parameters = {}
    output_features = []
    dropped_features = []

    for j, feature in enumerate(features):
        # Mean-imputed entries have zero deviation from the mean.
        variance = max(float(m2[j]) / training_rows, 0.0)
        scale = float(np.sqrt(variance))
        keep_value = bool(observed[j] > 0 and scale > 0)
        keep_indicator = bool(0 < missing[j] < training_rows)

        parameters[feature] = {
            "observed_training_rows": int(observed[j]),
            "missing_training_rows": int(missing[j]),
            "log1p_imputation_mean": (
                float(mean[j]) if observed[j] > 0 else None
            ),
            "scale_after_mean_imputation": scale,
            "keep_value": keep_value,
            "keep_missing_indicator": keep_indicator,
        }

        if keep_value:
            output_features.append(feature)
        else:
            dropped_features.append(feature)

        if keep_indicator:
            output_features.append(f"{feature}__missing")

    report = {
        "fitted_split": "train",
        "training_rows": training_rows,
        "input_features": features,
        "output_features": output_features,
        "output_feature_count": len(output_features),
        "dropped_value_features": dropped_features,
        "separate_encoding_columns": sorted(SEPARATE_ENCODING),
        "transformation_order": [
            "Record missingness before imputation",
            "Apply log1p to numerical measurements",
            "Impute with observed training log1p mean",
            "Subtract training mean and divide by stored scale",
            "Append retained missingness indicators as unscaled 0/1",
        ],
        "parameters": parameters,
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    temporary = OUTPUT.with_suffix(".json.partial")
    temporary.write_text(
        json.dumps(report, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    temporary.replace(OUTPUT)

    print(f"\nTraining rows: {training_rows:,}")
    print(f"Input numerical features: {len(features)}")
    print(f"Output features: {len(output_features)}")
    print(f"Dropped value features: {dropped_features}")
    print(f"Parameters saved: {OUTPUT}")


if __name__ == "__main__":
    main()
import hashlib
import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
INPUT_DIR = ROOT / "data/processed/cicids2017/clean_inputs"
OUTPUT_DIR = ROOT / "data/processed/cicids2017/feature_shards"
PARAMETERS = ROOT / "artifacts/preprocessing/numeric_preprocessor.json"
MANIFEST = OUTPUT_DIR / "manifest.json"

EXPECTED_ROWS = {
    "train": 1_668_477,
    "validation": 458_953,
    "test": 703_198,
}


def transform(chunk, config):
    features = config["input_features"]
    parameters = config["parameters"]
    columns = []

    for feature in features:
        raw = chunk[feature]
        values = pd.to_numeric(
            raw.mask(raw.eq("")),
            errors="raise",
        ).to_numpy(dtype=np.float64)

        if np.isinf(values).any() or (values < 0).any():
            raise ValueError(f"Unclean values in {feature}")

        missing = np.isnan(values)
        settings = parameters[feature]

        if settings["keep_value"]:
            center = settings["log1p_imputation_mean"]
            scale = settings["scale_after_mean_imputation"]

            if center is None or not np.isfinite(scale) or scale <= 0:
                raise ValueError(f"Invalid fitted parameters: {feature}")

            transformed = np.log1p(values)
            transformed[missing] = center
            columns.append((transformed - center) / scale)

        if settings["keep_missing_indicator"]:
            columns.append(missing.astype(np.float64))

    matrix = np.column_stack(columns).astype(np.float32)

    if matrix.shape != (len(chunk), config["output_feature_count"]):
        raise ValueError("Transformed feature shape mismatch")
    if not np.isfinite(matrix).all():
        raise ValueError("Nonfinite transformed features")

    return matrix


def main():
    parameter_bytes = PARAMETERS.read_bytes()
    config = json.loads(parameter_bytes)

    if (
        config["fitted_split"] != "train"
        or config["training_rows"] != EXPECTED_ROWS["train"]
    ):
        raise ValueError("Unexpected preprocessor training information")

    # Verify the exact output order before writing arrays.
    expected_order = []
    for feature in config["input_features"]:
        settings = config["parameters"][feature]
        if settings["keep_value"]:
            expected_order.append(feature)
        if settings["keep_missing_indicator"]:
            expected_order.append(f"{feature}__missing")

    if expected_order != config["output_features"]:
        raise ValueError("Preprocessor feature ordering mismatch")

    files = sorted(INPUT_DIR.glob("*.csv"))
    if len(files) != 8:
        raise ValueError(f"Expected 8 cleaned files; found {len(files)}")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    rows_by_split = Counter()
    attack_rows = Counter()
    shards = []

    for index, path in enumerate(files, start=1):
        print(f"[{index}/8] Transforming {path.name}", flush=True)

        for chunk_index, chunk in enumerate(pd.read_csv(
            path,
            chunksize=20_000,
            dtype=str,
            encoding="utf-8",
            keep_default_na=False,
        )):
            splits = set(chunk["split"])
            if len(splits) != 1:
                raise ValueError(f"Mixed splits in chunk: {path.name}")

            split = next(iter(splits))
            if split not in EXPECTED_ROWS:
                raise ValueError(f"Unexpected split: {split}")

            matrix = transform(chunk, config)

            target = pd.to_numeric(
                chunk["target_binary"], errors="raise"
            ).to_numpy(dtype=np.float64)

            if not np.isin(target, [0, 1]).all():
                raise ValueError("Invalid binary targets")

            labels = chunk["Label"].to_numpy(dtype=str)
            if not np.array_equal(target, (labels != "BENIGN")):
                raise ValueError("Original labels disagree with targets")

            filename = f"{path.stem}.part-{chunk_index:04d}.npz"
            destination = OUTPUT_DIR / filename
            temporary = destination.with_suffix(".npz.partial")

            with temporary.open("wb") as handle:
                np.savez_compressed(
                    handle,
                    x=matrix,
                    y=target.astype(np.int64),
                    label=labels,
                    source_ip=chunk["Source IP"].to_numpy(dtype=str),
                    destination_ip=chunk["Destination IP"].to_numpy(
                        dtype=str
                    ),
                    source_port=chunk["Source Port"].to_numpy(
                        dtype=np.int64
                    ),
                    destination_port=chunk["Destination Port"].to_numpy(
                        dtype=np.int64
                    ),
                    protocol=chunk["Protocol"].to_numpy(dtype=np.int64),
                    window_start=chunk["window_start"].to_numpy(dtype=str),
                    window_end=chunk["window_end"].to_numpy(dtype=str),
                    source_file=chunk["source_file"].to_numpy(dtype=str),
                    source_record=chunk["source_record"].to_numpy(
                        dtype=np.int64
                    ),
                    split=np.asarray(split),
                )

            temporary.replace(destination)
            rows_by_split[split] += len(chunk)
            attack_rows[split] += int(target.sum())
            shards.append({
                "file": filename,
                "split": split,
                "rows": len(chunk),
            })

    if dict(rows_by_split) != EXPECTED_ROWS:
        raise ValueError(f"Unexpected output counts: {dict(rows_by_split)}")

    if dict(attack_rows) != {
        "train": 266_507,
        "validation": 2_216,
        "test": 288_923,
    }:
        raise ValueError("Attack counts changed during transformation")

    report = {
        "feature_count": config["output_feature_count"],
        "feature_names": config["output_features"],
        "feature_dtype": "float32",
        "preprocessor_sha256": hashlib.sha256(parameter_bytes).hexdigest(),
        "rows_by_split": dict(rows_by_split),
        "attack_rows_by_split": dict(attack_rows),
        "shard_count": len(shards),
        "shards": shards,
    }

    temporary_manifest = MANIFEST.with_suffix(".json.partial")
    temporary_manifest.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )
    temporary_manifest.replace(MANIFEST)

    print(f"\nFeature count: {config['output_feature_count']}")
    print(f"Rows by split: {dict(rows_by_split)}")
    print(f"Attack rows: {dict(attack_rows)}")
    print(f"Shards written: {len(shards)}")
    print(f"Manifest saved: {MANIFEST}")


if __name__ == "__main__":
    main()
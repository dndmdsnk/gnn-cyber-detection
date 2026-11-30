import json
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
REPORT_DIR = ROOT / "reports"
INPUT = REPORT_DIR / "graph_window_label_counts.csv"
OUTPUT_DIR = ROOT / "data/splits/cicids2017"

DAY_SPLIT = {
    "2017-07-03": "train",
    "2017-07-04": "train",
    "2017-07-05": "train",
    "2017-07-06": "validation",
    "2017-07-07": "test",
}

EXPECTED = {
    "train": (300, 1_668_530),
    "validation": (98, 458_968),
    "test": (98, 703_245),
}


def main():
    counts = pd.read_csv(INPUT, encoding="utf-8")
    counts["window_start"] = pd.to_datetime(
        counts["window_start"],
        format="ISO8601",
        errors="raise",
    )

    if counts[["window_start", "label", "rows"]].isna().any().any():
        raise ValueError("Missing inventory values")

    if counts.duplicated(["window_start", "label"]).any():
        raise ValueError("Repeated window-label inventory entries")

    if (
        (counts["rows"] <= 0).any()
        or counts["rows"].mod(1).ne(0).any()
    ):
        raise ValueError("Row counts must be positive integers")

    counts["split"] = (
        counts["window_start"].dt.strftime("%Y-%m-%d").map(DAY_SPLIT)
    )
    if counts["split"].isna().any():
        raise ValueError("Unexpected capture date")

    counts["attack_rows"] = counts["rows"].where(
        counts["label"].ne("BENIGN"), 0
    )

    manifest = (
        counts.groupby(["window_start", "split"], as_index=False)
        .agg(
            rows=("rows", "sum"),
            attack_rows=("attack_rows", "sum"),
        )
        .sort_values("window_start")
    )
    manifest["benign_rows"] = manifest["rows"] - manifest["attack_rows"]
    manifest["window_end"] = (
        manifest["window_start"] + pd.Timedelta(minutes=5)
    )

    if manifest["window_start"].duplicated().any():
        raise ValueError("A window appears in multiple splits")

    train_labels = set(counts.loc[counts["split"].eq("train"), "label"])
    summary = {}

    for split, (expected_windows, expected_rows) in EXPECTED.items():
        selected = manifest.loc[manifest["split"].eq(split)]
        labels = (
            counts.loc[counts["split"].eq(split)]
            .groupby("label")["rows"]
            .sum()
        )

        if (
            len(selected) != expected_windows
            or int(selected["rows"].sum()) != expected_rows
        ):
            raise ValueError(f"Unexpected counts for {split}")

        summary[split] = {
            "windows": len(selected),
            "rows": int(selected["rows"].sum()),
            "benign_rows": int(selected["benign_rows"].sum()),
            "attack_rows": int(selected["attack_rows"].sum()),
            "original_label_counts": {
                label: int(number) for label, number in labels.items()
            },
            "labels_absent_from_training": sorted(
                set(labels.index) - train_labels
            ),
        }

    report = {
        "task": "Binary flow classification: BENIGN=0, ATTACK=1",
        "split_rule": DAY_SPLIT,
        "window_minutes": 5,
        "splits": summary,
        "status": (
            "Window assignment only. Flow availability, duplicate "
            "placement, and temporal-context checks remain pending."
        ),
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    manifest.to_csv(OUTPUT_DIR / "window_split_manifest.csv", index=False)
    (OUTPUT_DIR / "split_summary.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nFiles saved in: {OUTPUT_DIR}")


if __name__ == "__main__":
    main()
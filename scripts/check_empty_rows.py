from collections import Counter
from pathlib import Path

import pandas as pd

root = Path(__file__).resolve().parents[1]
path = (
    root / "data/raw/cicids2017/extracted"
    / "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
)

counts = Counter()
markers = ["", "nan", "na", "n/a", "null", "none"]

for chunk in pd.read_csv(
    path,
    chunksize=20_000,
    dtype=str,
    encoding="cp1252",
    keep_default_na=False,
):
    chunk.columns = chunk.columns.str.strip()

    missing = chunk.apply(
        lambda column: column.str.strip().str.lower().isin(markers)
    )

    all_missing = missing.all(axis=1)
    missing_label = missing["Label"]

    counts["total_rows"] += len(chunk)
    counts["all_fields_missing"] += int(all_missing.sum())
    counts["missing_label_with_other_data"] += int(
        (missing_label & ~all_missing).sum()
    )
    counts["labelled_rows"] += int((~missing_label).sum())

assert counts["total_rows"] == (
    counts["all_fields_missing"]
    + counts["missing_label_with_other_data"]
    + counts["labelled_rows"]
)

for name, count in counts.items():
    print(f"{name}: {count:,}")
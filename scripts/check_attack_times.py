from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data/raw/cicids2017/extracted"


def parse_times(values):
    parsed = pd.to_datetime(
        values, format="%d/%m/%Y %H:%M", errors="coerce"
    )
    for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S.%f"):
        remaining = parsed.isna()
        if remaining.any():
            parsed.loc[remaining] = pd.to_datetime(
                values.loc[remaining], format=fmt, errors="coerce"
            )
    return parsed


def main():
    files = sorted(DATA_DIR.rglob("*.csv"))
    if len(files) != 8:
        raise ValueError(f"Expected 8 CSV files; found {len(files)}")

    for path in files:
        encoding = "cp1252" if "WebAttacks" in path.name else "utf-8-sig"
        ranges = {}

        for chunk in pd.read_csv(
            path,
            chunksize=20_000,
            dtype=str,
            encoding=encoding,
            keep_default_na=False,
            usecols=lambda name: name.strip() in {"Timestamp", "Label"},
        ):
            chunk.columns = chunk.columns.str.strip()
            labels = chunk["Label"].str.strip()

            # Inspect attack records only for this diagnostic.
            selected = ~labels.str.lower().isin(
                ["benign", "", "nan", "na", "n/a", "null", "none"]
            )
            attack = chunk.loc[selected].copy()
            if attack.empty:
                continue

            attack["Label"] = attack["Label"].str.strip()
            attack["parsed"] = parse_times(
                attack["Timestamp"].str.strip()
            )

            if attack["parsed"].isna().any():
                raise ValueError(f"Unparsed attack timestamps: {path.name}")

            for label, group in attack.groupby("Label"):
                earliest = group["parsed"].min()
                latest = group["parsed"].max()
                hours = set(group["parsed"].dt.hour.tolist())

                if label not in ranges:
                    ranges[label] = {
                        "count": 0,
                        "earliest": earliest,
                        "latest": latest,
                        "hours": set(),
                    }

                item = ranges[label]
                item["count"] += len(group)
                item["earliest"] = min(item["earliest"], earliest)
                item["latest"] = max(item["latest"], latest)
                item["hours"].update(hours)

        print(f"\nFILE: {path.name}", flush=True)
        if not ranges:
            print("  No attack-labelled records")
        for label, item in sorted(ranges.items()):
            print(f"  {label}: {item['count']:,} rows")
            print(f"    Recorded minimum: {item['earliest']}")
            print(f"    Recorded maximum: {item['latest']}")
            print(f"    Recorded hours: {sorted(item['hours'])}")


if __name__ == "__main__":
    main()
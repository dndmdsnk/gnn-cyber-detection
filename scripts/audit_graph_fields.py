import json
from collections import Counter
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data/raw/cicids2017/extracted"
OUTPUT = ROOT / "reports/graph_fields_audit.json"

EXPECTED_DATES = {
    "Monday": "2017-07-03",
    "Tuesday": "2017-07-04",
    "Wednesday": "2017-07-05",
    "Thursday": "2017-07-06",
    "Friday": "2017-07-07",
}


@lru_cache(maxsize=100_000)
def valid_ip(value):
    try:
        ip_address(value)
        return True
    except ValueError:
        return False


def audit(path):
    encoding = "cp1252" if "WebAttacks" in path.name else "utf-8-sig"
    expected = EXPECTED_DATES[path.name.split("-")[0]]
    counts = Counter()
    dates = Counter()
    hours = Counter()
    examples = []

    for chunk in pd.read_csv(
        path,
        chunksize=20_000,
        dtype=str,
        encoding=encoding,
        keep_default_na=False,
    ):
        chunk.columns = chunk.columns.str.strip()
        chunk = chunk.apply(lambda column: column.str.strip())
        counts["parsed_rows"] += len(chunk)

        missing = chunk.apply(
            lambda column: column.str.lower().isin(
                ["", "nan", "na", "n/a", "null", "none"]
            )
        )
        empty = missing.all(axis=1)
        counts["empty_rows"] += int(empty.sum())
        chunk = chunk.loc[~empty].copy()
        counts["nonempty_rows"] += len(chunk)

        if chunk.empty:
            continue

        source_ok = chunk["Source IP"].map(valid_ip)
        destination_ok = chunk["Destination IP"].map(valid_ip)

        # Accept explicit day-first formats with minutes or seconds.
        raw_time = chunk["Timestamp"]
        parsed = pd.to_datetime(
            raw_time, format="%d/%m/%Y %H:%M", errors="coerce"
        )
        for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S.%f"):
            remaining = parsed.isna()
            if remaining.any():
                parsed.loc[remaining] = pd.to_datetime(
                    raw_time.loc[remaining], format=fmt, errors="coerce"
                )

        date_text = parsed.dt.strftime("%Y-%m-%d")
        wrong_date = parsed.notna() & date_text.ne(expected)

        counts["invalid_source_ip"] += int((~source_ok).sum())
        counts["invalid_destination_ip"] += int((~destination_ok).sum())
        counts["unparsed_timestamp"] += int(parsed.isna().sum())
        counts["unexpected_date"] += int(wrong_date.sum())

        dates.update(date_text.dropna().value_counts().to_dict())
        hours.update(
            parsed.dt.strftime("%H").dropna().value_counts().to_dict()
        )

        problem = (
            ~source_ok | ~destination_ok | parsed.isna() | wrong_date
        )
        if len(examples) < 5:
            examples.extend(
                chunk.loc[
                    problem,
                    ["Source IP", "Destination IP", "Timestamp", "Label"],
                ].head(5 - len(examples)).to_dict("records")
            )

    assert counts["parsed_rows"] == (
        counts["empty_rows"] + counts["nonempty_rows"]
    )

    return {
        "file": path.name,
        "expected_date": expected,
        "counts": dict(counts),
        "observed_dates": dict(dates),
        "observed_hours": dict(sorted(hours.items())),
        "problem_examples": examples,
    }


def main():
    files = sorted(DATA_DIR.rglob("*.csv"))
    if len(files) != 8:
        raise ValueError(f"Expected 8 CSV files; found {len(files)}")

    results = []
    for path in files:
        print(f"Checking {path.name}", flush=True)
        result = audit(path)
        results.append(result)
        print(json.dumps(result["counts"], indent=2), flush=True)

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(
        json.dumps(results, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"\nReport saved: {OUTPUT}")


if __name__ == "__main__":
    main()
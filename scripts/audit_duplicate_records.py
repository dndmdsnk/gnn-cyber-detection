import hashlib
import json
import sqlite3
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
INPUT_DIR = ROOT / "data/interim/cicids2017"
REPORT_DIR = ROOT / "reports"
DATABASE = REPORT_DIR / "duplicate_audit.sqlite"
OUTPUT = REPORT_DIR / "duplicate_records_audit.json"

EXCLUDED = {
    "Label",
    "source_file",
    "source_record",
    "timestamp_interpreted",
    "timestamp_shifted_12h",
}


def fingerprint(values):
    # JSON preserves field boundaries when values contain punctuation.
    payload = json.dumps(
        values, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).digest()


def main():
    files = sorted(INPUT_DIR.glob("*.csv"))
    if len(files) != 8:
        raise ValueError(f"Expected 8 files; found {len(files)}")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(DATABASE) as connection:
        # Rebuild this generated diagnostic table on every run.
        connection.execute("DROP TABLE IF EXISTS records")
        connection.execute("""
            CREATE TABLE records (
                fingerprint BLOB NOT NULL,
                label TEXT NOT NULL,
                occurrences INTEGER NOT NULL,
                PRIMARY KEY (fingerprint, label)
            ) WITHOUT ROWID
        """)
        connection.commit()

        total_rows = 0
        expected_columns = None

        for index, path in enumerate(files, start=1):
            print(f"[{index}/8] Checking {path.name}", flush=True)

            for chunk in pd.read_csv(
                path,
                chunksize=20_000,
                dtype=str,
                encoding="utf-8",
                keep_default_na=False,
            ):
                chunk.columns = chunk.columns.str.strip()

                if not chunk.columns.is_unique:
                    raise ValueError(f"Duplicate column names: {path.name}")

                columns = sorted(
                    column for column in chunk.columns
                    if column not in EXCLUDED
                )
                if expected_columns is None:
                    expected_columns = columns
                elif columns != expected_columns:
                    raise ValueError(f"Different field layout: {path.name}")

                values = chunk[columns].apply(
                    lambda column: column.str.strip()
                )
                labels = chunk["Label"].str.strip()

                batch = [
                    (fingerprint(row), label, 1)
                    for row, label in zip(
                        values.itertuples(index=False, name=None),
                        labels,
                    )
                ]

                with connection:
                    connection.executemany("""
                        INSERT INTO records
                            (fingerprint, label, occurrences)
                        VALUES (?, ?, ?)
                        ON CONFLICT(fingerprint, label)
                        DO UPDATE SET
                            occurrences = occurrences + excluded.occurrences
                    """, batch)

                total_rows += len(chunk)

        if total_rows != 2_830_743:
            raise ValueError(f"Unexpected row count: {total_rows:,}")

        summary = connection.execute("""
            SELECT
                COUNT(*),
                COALESCE(SUM(n), 0),
                COALESCE(SUM(CASE WHEN n > 1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(n - 1), 0),
                COALESCE(SUM(CASE WHEN label_count > 1
                                  THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN label_count > 1
                                  THEN n ELSE 0 END), 0)
            FROM (
                SELECT fingerprint,
                       SUM(occurrences) AS n,
                       COUNT(*) AS label_count
                FROM records
                GROUP BY fingerprint
            )
        """).fetchone()

        (
            distinct_fingerprints,
            accounted_rows,
            repeated_groups,
            additional_occurrences,
            conflicting_groups,
            rows_in_conflicting_groups,
        ) = summary

        if accounted_rows != total_rows:
            raise ValueError("Duplicate audit row accounting failed")

        per_label = [
            {
                "label": label,
                "rows": count,
                "additional_same_label_occurrences": repeats,
            }
            for label, count, repeats in connection.execute("""
                SELECT label, SUM(occurrences), SUM(occurrences - 1)
                FROM records
                GROUP BY label
                ORDER BY SUM(occurrences) DESC
            """)
        ]

    report = {
        "total_rows": total_rows,
        "comparison_fields": expected_columns,
        "method": (
            "SHA-256 of JSON-encoded, whitespace-trimmed original "
            "field strings; label and added metadata excluded."
        ),
        "distinct_fingerprints": distinct_fingerprints,
        "repeated_fingerprint_groups": repeated_groups,
        "additional_occurrences_beyond_first": additional_occurrences,
        "conflicting_label_groups": conflicting_groups,
        "rows_in_conflicting_label_groups": rows_in_conflicting_groups,
        "per_label": per_label,
        "rows_removed": 0,
    }

    OUTPUT.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nReport saved: {OUTPUT}")


if __name__ == "__main__":
    main()
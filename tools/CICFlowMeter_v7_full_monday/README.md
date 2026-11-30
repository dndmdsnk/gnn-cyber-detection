# Frozen V7 full Monday audit

Run in your activated Windows project environment:

    python tools\CICFlowMeter_v7_full_monday\run_full_audit.py

Requirements: existing Java 8 JAVA_HOME, Python 3.11+, the reviewed frozen V7 build, original Monday CSV, Monday compatibility PCAP, and frozen numeric_preprocessor.json. Standard library only. Allow at least 8 GiB free disk space. No package downloads, model inference or training.

The runner discovers exactly one legacy_candidate_v7_* directory whose candidate JAR SHA-256 is 5fdd58df87bee51f7140b5f2cde668a488eaf2dd7536ecf5b27f70b983d04cfb. If multiple identical builds exist, provide --v7-dir with the intended directory. Runtime dependency hashes and native DLL are also verified. It does not rebuild or modify V7.

Stage 1: verify full PCAP hash, export unchanged capture to a new v7_full_monday_* directory using Java max heap 2048 MiB, verify packet totals and CSV schema/metadata. Negative durations are recorded, not deleted.
Stage 2: compare original and exported CSVs with disk-backed SQLite, batch size 2000 and a 32 MiB SQLite cache. Exact core matching is unchanged from the V6 audit. Duplicates are not forced into pairs; missing and ambiguous coverage is reported. Original duplicate Fwd Header Length columns are preserved separately. Negative-duration rows are retained for alignment and excluded from numeric transformation. Frozen parameters create 75 numeric features; no refitting. All input CSV/preprocessor hashes are rechecked after comparison.

Expected terminal output ends with a path to v7_full_monday_audit_results.zip. Upload that ZIP; keep the large CSV, log and comparison.sqlite locally. Counts equal to the original are not assumed for the export and do not alone establish parity. The ZIP includes export provenance, inspection, comparison and record-level status tables. V6 baseline counts are included for context, but aggregate changes do not prove individual improvements.

Resume only after a successful export if the comparison was interrupted:

    python tools\CICFlowMeter_v7_full_monday\run_full_audit.py --resume-export-dir artifacts\exporter_audit\v7_full_monday_YOUR_TIMESTAMP

Use the exact export folder printed by the first run, not a comparison subfolder. Resume checks the CSV hash, export provenance and frozen runtime, then creates a fresh comparison directory. Existing outputs remain untouched. Failed or incomplete exports cannot be resumed.

Validation before delivery: 48 supplied V7 native references reproduce all 75 float32 features with this comparison engine. Reversed order, ambiguous groups, unmatched signatures, feature mutation, invalid-duration exclusion and duplicate headers tested. Native V7 CSV inspection tested on 452 rows; wrong metadata profile detected. Native full Monday execution remains to be performed on Windows.

Limitations: full Monday is development evidence, not an independent holdout. Protocol-zero behavior, historical header anomalies and unresolved TCP differences remain under investigation. Timestamp/timezone interpretation, graph windows, node features and predictions are not compared. No full compatibility or live detection approval is implied by completion.

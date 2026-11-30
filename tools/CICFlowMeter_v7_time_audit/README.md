# V7 Monday timing audit

Run from activated project environment:

    python tools\CICFlowMeter_v7_time_audit\run_time_audit.py

Python 3.11+ standard library only. No Java, packet export, training or inference. Uses the reviewed V7 comparison database in artifacts/exporter_audit/v7_full_monday_20261129_202338_536668/comparison_* and selects it by the exact reviewed report SHA-256. If multiple identical reports exist, supply --comparison-dir with the intended comparison directory.

The original and V7 exported CSV hashes are checked. The database is opened SQLite mode=ro and query_only. It reads 527,938 valid unique pairs in two passes with a 32 MiB SQLite cache. Output goes to a fresh time_audit_* subdirectory. No prior outputs are overwritten.

Original Monday timestamps use the existing day-first interpretation and 01-05 afternoon rule; no timezone is assigned. Export epochs are read as integer microseconds. The most frequent whole-second offset is evaluated as a diagnostic wall-clock alignment scenario. Tied modes stop scenario evaluation but still produce the offset inventory. All offset bins are counted; the top 20 are included in the report. Offsets and mismatches are not automatically corrected.

The optional original-second truncation scenario is explicitly an assumption, not proof of historical timestamp formatting semantics. Matching last-packet/completion windows does not establish actual exporter availability or full graph equivalence. Counts exclude ambiguous/unmatched and invalid-duration records.

Upload v7_timing_audit_results.zip printed at completion. It contains timing_report.json and matched_window_counts.json. See COMPATIBILITY_SCOPE.md for frozen evidence and unresolved limits. Local test validation is documented separately; full Monday timing results await your run.

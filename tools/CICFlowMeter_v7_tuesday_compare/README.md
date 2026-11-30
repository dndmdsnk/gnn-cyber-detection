# Frozen V7 Tuesday comparison

Run in the existing activated project environment:

    python tools\CICFlowMeter_v7_tuesday_compare\run_comparison.py

No new packages are required: Python standard library only. No Java export,
model inference, graph creation, timestamp correction, or preprocessing fitting.
The existing frozen V7 runtime files are fingerprinted but not executed.

Default export directory:
artifacts/exporter_audit/v7_full_tuesday_20261130_025550_615280

Default original input:
data/raw/cicids2017/extracted/Tuesday-WorkingHours.pcap_ISCX.csv

Optional --project-root and --export-dir may relocate these inputs. The reviewed
export summary and CSV hashes must still match. Original Tuesday CSV has no
previously supplied authoritative hash: the script records its first-use SHA-256,
checks the prior row count (445909), invalid-duration count (17), schema and label
inventory, then rechecks its hash after processing. These checks do not establish
publisher authentication.

Comparison uses SQLite on disk with a 32 MiB cache and 2000-row ingestion batches.
Allow 8 GiB free disk space. No original files are edited. Each run creates a new
comparison_* subdirectory, so rerunning does not overwrite prior reports.

Matching excludes timestamp, label, Flow ID and row order. Exact directed
endpoints/ports, protocol, duration, packet totals and byte totals define each
signature. Only unique one-to-one signatures are paired. Ambiguous and unmatched
records remain in coverage. Negative-duration pairs remain in coverage but are
not transformed. Fwd Header Length duplicate headers are disambiguated, preserving
the first for model features and the second for raw inspection.

All 75 frozen model features are compared, alongside raw numeric fields. Original
BENIGN/FTP-Patator/SSH-Patator labels are used only AFTER matching to summarize
coverage and matched-pair results. Exporter labels are never used as ground truth.
Unmatched signatures may reflect extraction differences, not missing traffic.

Upload the printed v7_tuesday_comparison_results.zip. Keep comparison.sqlite and
both full CSV files locally. Do not delete anomalous rows or bypass a failed
hash/count check. This is a feature/coverage audit, not full compatibility or
held-out model evaluation. Tuesday was included in model training.

Validation: checked the reused comparison engine against 48 native V7 reference
pairs, reversed ordering, ambiguous signatures, unmatched signature, feature
mutation, negative duration, duplicate-header rejection, and label independence.
Syntax checks passed. Full Tuesday execution has not been performed here.

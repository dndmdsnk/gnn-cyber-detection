# V6 full Monday strict comparison

Run from your activated project environment (Python 3.11+):

    python tools\CICFlowMeter_v6_monday_compare\run_comparison.py

Standard library only. No package installation, Java export, PCAP scan, model inference, or preprocessing fit is performed.

Inputs are pinned by SHA-256: original Monday CSV, the successful V6 full Monday export from v6_full_monday_20261129_155744_459629, and the frozen numeric preprocessor. A different input stops the audit. All inputs remain unchanged.

The comparison uses a disk-backed SQLite database with a 32 MiB page cache, batched reads and writes. Allow several GB of free disk space and keep the process running; progress prints every 50,000 records. The SQLite audit remains local. Total process memory is not limited to the cache size.

Matching uses exact directed endpoints, protocol, duration, directional packet counts and byte totals, independent of row order and timestamps. Only signatures occurring once in each input are paired. Duplicate or ambiguous signatures are reported without forced matching. Exact matching can miss rounded quantities; an unmatched row is not proof of missing packets.

The original duplicated Fwd Header Length columns are preserved separately. Frozen model inputs use the first occurrence. Negative or nonfinite duration rows remain in raw alignment but are excluded from feature transformation. No records are removed from source files.

Outputs in a fresh artifacts/exporter_audit/v6_monday_comparison_* directory:
- full_monday_comparison.json: alignment coverage, raw differences and 75-feature comparisons.
- alignment_records.csv.gz: status of every input record.
- unique_pair_results.csv.gz: each unique pair and comparison result.
- v6_monday_comparison_results.zip: the three reports above; share this ZIP.
- comparison.sqlite: local working audit, not included in the results ZIP.

Completion does not imply compatibility approval. Inspect unmatched/ambiguous coverage, differences, and invalid-duration pair identity. Timezone alignment, graph windows, node aggregation, predictions and other days are outside this audit.

Validation before delivery: 48 supplied native V6 reference flows reproduce all 75 float32 features; reversed row order preserves matches. Controlled duplicate signatures, unmatched core fields, feature changes and negative duration pairs are correctly reported. Unexpected duplicate headers are rejected. The full Monday files were not available locally for this test.

Tuesday V7 diagnostic audit

Run from D:\gnn-cyber-detection:
python tools\CICFlowMeter_v7_tuesday_diagnostics\run_diagnostics.py

Requires the existing reviewed Tuesday comparison.sqlite and frozen numeric_preprocessor.json. Uses Python standard library only. Auto-detects the reviewed comparison by its report hash. Optional --comparison-dir accepts a different location. Source DB is opened read-only and fingerprinted before/after. A fresh diagnostic SQLite index is retained locally; only compressed reports are bundled. Allow 3 GiB free disk space.

No exporter rebuild, packet scan, training, threshold change or inference. Relaxed duration candidates require uniqueness over all source rows and are not accepted as validated identities. First-eight-per-label samples are deterministic, not representative random samples. Raw numeric delta histograms are descriptive, not proof of cause.

Local validation: synthetic strict mismatch, relaxed unique pairing, ambiguity exclusion, unmatched coverage, numeric deltas and CSV output checks passed. Full Tuesday run must be performed on your Windows project; its database is not available here.

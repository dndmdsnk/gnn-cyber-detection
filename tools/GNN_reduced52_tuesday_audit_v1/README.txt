Tuesday reduced-52 compatibility audit: reference selection only.

Run from D:\gnn-cyber-detection:
python tools\GNN_reduced52_tuesday_audit_v1\prepare_tuesday_audit.py

Reads original Tuesday CSV (445909 rows), frozen feature schema and frozen preprocessor.
Selects 24 distinct endpoint pairs: TCP/UDP x three duration bins x four references.
Uses original record order and a fixed hash seed, not model scores or exporter matches.
Records source SHA-256 and checks it is unchanged; it does not independently authenticate the original download.
Known development endpoints in the bundled manifest are excluded in both directions.
Previous whole-day Tuesday audits mean this is not an untouched holdout.
No PCAP scan, export, model inference, retraining or threshold changes.
Upload reduced52_tuesday_selection_results.zip printed at completion.
Do not replace references after seeing results.

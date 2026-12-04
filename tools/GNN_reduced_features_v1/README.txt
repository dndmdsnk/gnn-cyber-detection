Reduced-feature Hybrid GNN experiment v1

Extract folder into D:\gnn-cyber-detection\tools.
From the activated project venv run:
python tools\GNN_reduced_features_v1\check_reduced_hybrid.py
If that succeeds:
python tools\GNN_reduced_features_v1\train_reduced_hybrid.py --epochs 10 --patience 3 --device auto

This is a fresh model, not a resumed baseline. GCN, GraphSAGE and GAT remain.
52 retained edge columns and 106 rebuilt node columns.
22 observed payload-dependent value features plus Flow Bytes/s__missing removed.
Retained per-feature preprocessing parameters reuse the original training-only fit.
Original graphs are read-only; topology and labels are preserved, and node means
are recomputed using only retained edge values. No graph files are overwritten.
Each run writes artifacts/training/hybrid_reduced_<timestamp> with its schema,
configuration, history and best/last checkpoints. Original model is untouched.
Train: Monday-Wednesday. Validation: Thursday. Test graphs are not loaded.
Best checkpoint selected by validation average precision, patience 3 by default.
Metrics at threshold 0.5 are diagnostic; select a NEW threshold on validation
later. Do NOT reuse baseline threshold 0.861933171749115 or deploy this checkpoint
through the existing dashboard's 75/152-feature pipeline.

Limits: selected Monday development fixtures motivated feature removal. Neither
retained-feature compatibility nor good detection performance is established.
Flow omission/segmentation and complete-window graph construction remain separate
issues. Friday was evaluated for the earlier baseline; a later comparison on it
must not be presented as a newly untouched test set.

Local checks passed: syntax, feature isolation, incoming/outgoing mean rebuilding,
missing-indicator removal, invalid shape rejection. Torch was not installed on
the authoring host, so native model forward/backward checks are supplied in the
preflight script and must pass on the target laptop. No training has yet occurred.

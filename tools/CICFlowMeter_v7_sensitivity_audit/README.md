# V7 matched-cohort graph and prediction sensitivity audit

Run from the existing activated project environment:

    python tools\CICFlowMeter_v7_sensitivity_audit\run_sensitivity.py

This experiment imports your existing reviewed `scripts/hybrid_gnn.py` and
`scripts/inference_graph.py`. It does not replace project source or build a new
model. Their exact hashes and the frozen decision policy are checked before use.
The epoch-4 checkpoint and preprocessor hashes must match the frozen baseline.
No additional packages are needed beyond the working project environment.

## Experiment

All four scenarios contain the SAME 527,938 valid uniquely aligned Monday flows:

| Scenario | Numeric edge features | Completion windows |
| --- | --- | --- |
| A | Original | Original interpreted start + duration |
| B | Original | Export last-seen minus diagnostic 10,800-second offset |
| C | V7 export | Original interpreted start + duration |
| D | V7 export | Export last-seen minus diagnostic 10,800-second offset |

Ambiguous (1,963), unmatched (2), and invalid-duration (15) records per input are
excluded from this controlled cohort. Consequently these are restricted-cohort
graphs, NOT the original full Monday graphs. Scores from A must not be described
as a reproduction of the saved full-graph training baseline. Monday is training-day
benign traffic: this is a sensitivity experiment, not held-out accuracy.

The 3-hour offset is a Monday diagnostic scenario, not an authoritative timezone
or a live conversion rule. Last-seen timestamps do not establish exporter emission
or availability. No labels enter the graph or inference. No fitting, optimizer
updates, threshold selection, packet export, or source-file modification occurs.

## Processing and outputs

The comparison database is opened read-only; a new local staging database holds
only the paired cohort. Stored feature vectors are recomputed and checked against
the frozen preprocessing parameters. The expected 256 moved flows and 407 feature
mismatch pairs are checked before inference.

CPU only, default 2 threads, one graph at a time. At least 3 GiB free disk space is
required. This runs all four scenarios, approximately 392 graph evaluations, so
it takes longer than the timing-only audit. Progress is printed every 50,000
staged pairs and every ten graph windows. Do not launch multiple copies together.
`--threads 1` reduces CPU parallelism; `--comparison-dir` disambiguates duplicate
copies of the reviewed comparison report. A rerun creates a new directory; there
is no resume feature and existing partial outputs are not overwritten.

Each pair receives one score per scenario, aligned by original/export source
record identity, not output order. Score changes, threshold flips (including
exact threshold equality), and subgroup metrics separate moved/unmoved and
feature-matched/mismatched flows. This reveals context effects on unchanged flows.
Window graph comparisons align node features by IP and edge membership by source
record. Tiny numerical differences are reported separately using a 1e-5 score
comparison tolerance; threshold decisions always use the exact frozen threshold.

Upload only `v7_sensitivity_results.zip` printed at completion. It contains:
- sensitivity_report.json
- window_graph_statistics.json
- window_graph_differences.json
- paired_scores.csv.gz (all cohort scores, including unflagged flows)
- run_code_hashes.json

Keep `matched_cohort.sqlite`, `scores.npy`, and `graph_snapshots` locally.
If the script stops, send the error. Do not bypass hash or count checks.

## Validation scope

Seven local tests cover staging, exclusion, sub-second boundary crossing,
scenario membership, vector corruption rejection, threshold equality and flip
directions, score identity/NaN rejection, IP-aligned node comparisons, and empty
snapshots. All passed. Syntax checks passed.

The actual trained checkpoint and full Monday database are on the user's Windows
machine; full model execution was NOT performed in the preparation environment.
The run checks repeated CPU inference on its first actual graph and requires
finite scores for every pair in every scenario before writing a success report.

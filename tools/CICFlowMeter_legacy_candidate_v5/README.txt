CICFlowMeter legacy candidate V4 — UDP window sentinel only

Run on Windows with the existing JDK 8 and Python environment:
python tools\CICFlowMeter_legacy_candidate_v4\run_experiment.py

Uses the reviewed tools/CICFlowMeter-first-packet source and the existing
first_packet_runtime_20261030_105958_865/CICFlowMeter-4.0 base runtime.
A new source/runtime copy and a separate candidate JAR are created in a fresh
audit directory. Existing candidates and frozen ML artifacts are preserved.
No Gradle/Maven download, whole-day export, training or model inference occurs.

V4 change:
For protocol 17 only, both Init_Win_bytes accessors return -1. Both CSV dumping
paths use these accessors. TCP values/internal counters and all header features
remain unchanged. Profile marker becomes legacy_candidate_v4.
Evidence: all 626,913 valid-duration UDP records in original Mon-Wed CSVs use
-1 for both window fields. The frozen cleaner treats -1 as missing; treating
these fields as zero instead changes both value features and missing indicators.
This is a CSV representation compatibility change, not a measured UDP TCP window.

Header limitation:
The original UDP headers/minimum segment values do not consistently match the
8-byte transport header interpretation. Their cause is unresolved. V4 does not
fabricate header values or claim full compatibility. Bulk differences also remain.
V3 experimental total-valued subflow features and previous candidate changes
are retained. These examples informed development; they are not independent tests.

The runner exports four small PCAP fixtures, compares five reference records,
and generates model_feature_comparison.json using the existing frozen 75-feature
numeric preprocessor. The exact preprocessor SHA-256 is checked. No parameters
are fitted. The comparison uses negative/nonfinite -> missing, log1p, stored
training mean imputation/scaling, missing indicators, and float32 outputs.
The standalone transformation was checked against the project's uploaded
transform_numeric_features.py on the long reference examples.
Node aggregation, graph completeness and model predictions are not tested here.

Local Java flow-core checks (decoded packet fields, not native Windows parsing):
Four TCP reference flows have no transformed feature differences. The UDP
reference has three: Fwd Header Length, Bwd Header Length, min_seg_size_forward.
All other candidate output columns remain unchanged relative to V3, except
profile marker and the two UDP window fields. Native Windows V4 run is pending.

Upload candidate_v4_results.zip printed at the end. A comparison-complete status
can include mismatches; inspect them before using the candidate for inference.
If the frozen parameter hash differs, the runner stops and retains export reports;
do not refit parameters just to make this check pass.

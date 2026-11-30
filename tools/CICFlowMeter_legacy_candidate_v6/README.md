# Experimental legacy candidate V6

## Why V6 exists

The frozen V5 independent engineering audit uniquely aligned all 48 selected
Monday flows. Exactly 42 had 75/75 equal float32 model inputs: UDP 24/24 and
TCP 18/24. Six TCP flows had model-input differences. This is exporter feature
parity on selected reference flows, not attack detection accuracy.

The report was independently recomputed from the submitted native CSV and frozen
preprocessor, reproducing every reported comparison value. References, CSV and
fixture hashes were checked; the manifest retains the frozen V5 hash. The full
capture itself is on the user's machine and was not rescanned locally.

Three flows (195633, 191005, 22306) have no backward packets. Original backward
window is -1; V5 exports 0. This changes both the scaled value and missing flag.
Three flows (58945, 277805, 69518) have a final FIN after gaps of 5,023,310,
14,699,786 and 5,959,719 microseconds respectively. Original Active/Idle values
are zero; V5 includes these closing gaps. Packet bytes establish those timings.
The reviewed V5 FlowGenerator skips its Active/Idle update on a closing FIN,
but BasicFlow.detectUpdateSubflows performs a second update inside addPacket.

## Only two behavior changes from V5

1. The backward-window getter returns -1 when the backward packet list is empty.
   Observed TCP receive-window zero remains zero. Existing UDP -1 handling remains.
2. Subflow detection skips its Active/Idle update for TCP FIN packets. The FIN
   still contributes to packet counts, bytes and flow duration. Non-FIN idle gaps
   retain their previous treatment. Flow segmentation and timeout rules unchanged.

The metadata profile is named legacy_candidate_v6. The original V5 and original
source/runtime are preserved. See changes_from_v5.diff. This is an experimental
compatibility profile supported by selected references, not proof of the exact
historical exporter source implementation.

## Run

Extract this ZIP into D:\gnn-cyber-detection\tools to create
CICFlowMeter_legacy_candidate_v6. In the existing project venv/JDK 8 session:

```powershell
Set-Location D:\gnn-cyber-detection
python tools\CICFlowMeter_legacy_candidate_v6\run_experiment.py
```

Defaults use the existing original source tools\CICFlowMeter-first-packet and
frozen V5 work directory:
artifacts\exporter_audit\legacy_candidate_v5_20261129_103745_228311.

The runner validates source/fixture/preprocessor/V5 hashes, creates a new source
and runtime copy, compiles three reviewed Java classes with your JDK 8, writes a
separate candidate JAR, and exports five bundled small PCAPs. It does not rescan
the 10 GB Monday capture or download Gradle/Maven dependencies. No model is run.
Upload candidate_v6_results.zip from the output path printed at completion.
The report retains unmatched, ambiguous and mismatched outcomes if present.

## What has and has not been tested

Local actual Java FlowGenerator/BasicFlow tests reproduce all 77 reference flows
with 75/75 exactly equal float32 inputs: 48 V5-audit regressions, 25 earlier UDP
references, two short TCP references and two long TCP references. Packet fields
were decoded by a Python harness, including the unchanged V5 UDP context rule.
This is not a local native jNetPcap execution; the Windows runner must confirm it.

Synthetic boundary tests preserve observed backward receive-window zero and
non-FIN idle gaps while excluding a closing FIN gap. checks/local_validation.json
records the results. checks/v5_independent_comparison.json preserves V5 failures.

The 48-reference audit informed V6 and is now development data for V6. Even a
77/77 native regression pass will require a new frozen-candidate independent
sample and broader checks. Do not present this as independent V6 validation,
full exporter/graph/window parity, or real-world detection accuracy.
Dropped bulk-feature differences remain visible. Fragmented flows, IPv6, full
capture coverage, complete node aggregation, prediction parity and live timing
are not approved by this experiment. Model, threshold and preprocessing stay frozen.

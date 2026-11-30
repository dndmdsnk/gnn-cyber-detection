# Frozen V6 independent engineering audit

The reviewed Windows V6 native development regression has 77/77 uniquely aligned
reference flows with 75/75 exactly equal float32 model input features. Independent
recomputation from the submitted CSVs reproduced every comparison. The only raw
numeric differences in that set are the three backward bulk columns already
excluded from the frozen model input. This is feature parity, not detection accuracy.

This next audit keeps the reviewed V6 implementation fixed and selects 48 new
reference endpoint pairs from the original Monday CSV: TCP 24 and UDP 24, with
eight per protocol/duration group (<1 second, 1–<60 seconds, 60–120 seconds).
All 76 endpoint pairs represented by the prior 77 reference flows are excluded.
Selection uses a fixed record-position SHA ranking, not candidate feature output.
See audit_plan.json for the recorded plan and limitations.

## Run

Save the ZIP in D:\gnn-cyber-detection\tools and extract into tools.
From your existing venv/JDK 8 session:

```powershell
Set-Location D:\gnn-cyber-detection
python tools\CICFlowMeter_v6_independent_audit\run_audit.py
```

The script locates the unique legacy_candidate_v6_* directory containing the
reviewed JAR by SHA-256. It does not pick the latest directory by timestamp.
If more than one identical reviewed build is found, specify --v6-dir with the
exact intended work directory. The frozen candidate SHA is:

b14ee797f304bd8cbdcb72a846efe8dec7349cdff9f52cf740e10203d2c7cc79

All Java dependency JAR hashes and the native jNetPcap DLL are also checked.
No compilation, exporter changes, model inference or preprocessing refit occurs.

The new references and manifest are persisted before packet extraction. The
full Monday compatibility PCAP is streamed once to build the small fixture;
there is no full-capture TShark processing. Raw selected packet bytes/order and
preceding TCP context for UDP are preserved. A 64 MiB fixture bound remains.

The known fragment evidence is reassessed against the NEW endpoints. Only
reviewed unrelated UDP fragments can be omitted, using full-source and exact
source-frame/packet/timestamp hashes. A selected fragmented endpoint or changed,
unreviewed or missing fragment stops the audit. Do not reselect after a stop.
The earlier fragment evidence does not approve arbitrary fragment handling.

At completion upload the printed v6_independent_results.zip. Reports include
all 48 outcomes, raw numeric mismatches, exact and tolerance-based model-feature
comparisons, unmatched/ambiguous cases, selected references, logs, PCAP and hashes.
An audit completing does not imply every reference passed.

## Limits

This is a new engineering sample for the frozen exporter, still from Monday
training data. It is not a fresh ML test set or a representative random estimate
of exporter accuracy. It does not establish full-day/complete-window parity,
node aggregation, prediction parity, IPv6, fragmented-flow support, attack-day
compatibility or live detection accuracy. If failures inform another candidate,
this sample becomes development data for that new candidate.

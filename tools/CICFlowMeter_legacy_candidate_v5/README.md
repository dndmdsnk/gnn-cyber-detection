# CICFlowMeter legacy candidate V5 — development context experiment

Run from an activated Python environment on the existing Windows/JDK 8 setup:

```powershell
Set-Location D:\gnn-cyber-detection
python tools\CICFlowMeter_legacy_candidate_v5\run_experiment.py
```

## What it does

1. Checks the reviewed reports, original Monday CSV hash, and full compatibility PCAP hash.
2. Streams the capture to select all 1,329 UDP packets for 25 development endpoint pairs, retaining the last valid IPv4 TCP packet before every selected UDP packet. Packet bytes and order are preserved. Memory is bounded; it does not load the full capture.
3. Builds a separate candidate source/runtime using the installed JDK 8. No Maven or Gradle downloads. Existing project, source, runtime, model and preprocessing files are not modified.
4. Runs three existing TCP fixtures (four reference flows) as regression checks.
5. Runs the new context-preserving fixture through the native Java exporter, matches 25 reference flows, compares numeric CSV fields and all 75 frozen edge features.
6. Produces a new `artifacts/exporter_audit/legacy_candidate_v5_TIMESTAMP/candidate_v5_results.zip`. Upload that ZIP.

## Interpretation

The supplied 24-flow Python audit matches all three header features for every selected reference. The additional anchor also matches. These observations motivated this candidate, so the V5 experiment is development validation, not an independent generalization test.

V5 explicitly emulates the observed preceding-IPv4-TCP-header behaviour. It does not claim to recover the historical native-memory bug. UDP header values should not be interpreted as physical UDP transport-header lengths under this profile.

An isolated UDP-only capture loses the context required by this experiment. Missing preceding TCP context is logged as `LEGACY_CONTEXT_MISSING`; the runner rejects it. IPv6, fragmentation, complete graph windows, node aggregates, predictions, deployment accuracy and full dataset compatibility are not approved by this experiment.

Bulk feature differences remain visible; the already-frozen model drops those value features. Other newly observed feature mismatches are reported without replacing or tuning their values.

## Local validation

- All three modified Java classes compile to Java 8 bytecode using the local compiler (host JDK 21, not a Windows native execution).
- Actual Java flow-core tests match 75/75 float32 features for four TCP references and the anchor UDP reference. For the anchor, header inputs come from the user's independently observed packet-context report.
- Extraction tests check preserved bytes/order, most recent TCP selection, and rejection of missing context. Comparison tests detect a deliberately introduced mismatch.
- The full Monday PCAP and Windows native packet-reader run are unavailable locally. The supplied runner performs that remaining native test on the user's PC.

No model inference, retraining, threshold changes or preprocessing refitting occur.

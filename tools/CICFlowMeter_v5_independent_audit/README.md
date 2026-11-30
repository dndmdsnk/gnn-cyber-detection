# Frozen V5 audit — new Monday endpoint pairs

This engineering audit uses the exact V5 native JAR already tested on your machine:

`c557ab4794f34c893a5f2ba8b020f0b151a46b47cdfd0b0a0a6ae065998f1068`

It does not rebuild or modify the exporter. It does not run or train the GNN.

## Run

Save/extract the package under `D:\gnn-cyber-detection\tools`, then run:

```powershell
Set-Location D:\gnn-cyber-detection
python tools\CICFlowMeter_v5_independent_audit\run_audit.py --v5-dir artifacts\exporter_audit\legacy_candidate_v5_20261129_103745_228311
```

The V5 directory must contain the exact JAR and its existing `runtime/CICFlowMeter-4.0` folder. Use the configured JAVA_HOME/JDK 8 session. No Maven/Gradle download or Java compilation is required.

## Scope and procedure

- Verify the frozen JAR, original Monday CSV, compatibility PCAP and preprocessor hashes.
- Exclude the 28 endpoint pairs used by the 29 prior reference flows.
- Select eight new endpoint pairs in each TCP/UDP and duration group (under 1 second, 1 to under 60 seconds, 60 to 120 seconds): 48 references in total.
- Selection uses a fixed hash rank and core eligibility rules, without consulting header values or candidate output. Keep this selection even if a reference fails; do not reroll for better results.
- Stream the full capture, preserving all packets of selected endpoint pairs and preceding IPv4 TCP context for UDP. Limit the extracted fixture to 64 MiB. Selected-address fragmentation causes an explicit stop.
- Run the existing frozen native JAR on this small fixture with a 768 MiB Java heap limit.
- Align only uniquely matching directed endpoints, protocol, duration, packet counts and payload totals. Compare remaining numeric columns and 75 frozen edge features. Report unmatched and ambiguous cases separately.
- Save `v5_independent_results.zip` in a new audit directory. Upload that ZIP.

This is a previously unused engineering sample under a fixed implementation, not a statistically representative population sample or an independent ML holdout. It remains Monday training data. Full exporter, complete-window graph, IPv6/fragmentation, node-feature, prediction and live-deployment compatibility are not certified.

All helper modules are Python standard-library code. Existing model files, source files, candidate JAR, preprocessing parameters and captures are read only. New artifacts are written to a new directory.

## Validation performed before delivery

- Recomputed all 25 native V5 UDP reference comparisons from uploaded CSV: 75/75 exactly equal float32 features for each.
- Re-extracted the uploaded 2,239-packet context fixture: identical PCAP bytes; 1,329 selected UDP plus 910 TCP context packets.
- Verified TCP selection overlapping UDP context does not duplicate packets.
- Verified deliberately duplicated matching rows produce ambiguity, and a deliberately perturbed feature produces a mismatch.
- Verified deterministic selection gives 48 unique endpoint pairs, eight per group, excludes supplied old pairs, and is unaffected by changing header values.

The new 48-reference Windows run is pending; its outcome is not assumed.

# V7 UDP captured-padding experiment

Run from the activated project environment:

    python tools\CICFlowMeter_legacy_candidate_v7\run_experiment.py

Requires existing JAVA_HOME pointing to JDK 8, the original reviewed tools/CICFlowMeter-first-packet source tree, frozen numeric_preprocessor.json, and the V6 experiment at artifacts/exporter_audit/legacy_candidate_v6_20261129_153921_252698. No downloads or package installations. Override --v6-dir only for the identical frozen V6 JAR/runtime in another folder.

The runner creates a fresh candidate source/runtime directory. It compiles against frozen V6, builds a new JAR, and invokes that candidate explicitly. The copied runtime launcher is not the experiment entry point; always use this Python runner. V6 JAR/runtime, original source, model and preprocessing remain unchanged. Input JAR/dependency/native DLL hashes are checked.

Change from V6: the instance IPv4 UDP reader counts captured bytes after the UDP header, including captured Ethernet padding. This is experimental historical-feature compatibility behavior, not the standard UDP payload definition. Only that expression and the exported profile marker change. No protocol-zero, initial-window, header emulation, fragmentation, TCP segmentation or timestamp changes are included. Read changes_from_v6.diff.

Seven bundled fixture tasks cover 127 references: the prior 77 development references, the former 48-flow V6 independent sample (now V7 regression evidence), and two padding examples. Exact core matching still requires endpoints, protocol, duration, counts and byte totals. No match is forced. Reports preserve unmatched/ambiguous/model-feature failures. Completion alone is not a pass: inspect all_reference_features_exact and per-task results.

The padding context fixture is a limited packet selection, not a complete graph window or full source capture. Windows native replay is required even though local core tests passed. Local tests compile the Java source and use Python-decoded packets with the actual Java flow generator; they do not execute Windows jNetPcap. All 127 local reference vectors matched exactly. See validation_summary.json.

Upload candidate_v7_results.zip printed at completion. Do not run full Monday export or use V7 for live inference until results are reviewed. No independent V7 validation, all-day compatibility approval, or detection accuracy claim is made.

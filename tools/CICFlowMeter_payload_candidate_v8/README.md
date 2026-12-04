# IPv4 payload candidate V8 — diagnostic experiment, not a deployment release

Extract this folder into D:\gnn-cyber-detection\tools, then run in the existing .venv:

    python tools\CICFlowMeter_payload_candidate_v8\run_experiment.py

The runner requires the same frozen V6 runtime, reviewed first-packet source,
JDK 8 JAVA_HOME and frozen preprocessor used by V7. Defaults remain identical
for those dependencies. It verifies their hashes and creates a fresh isolated
artifacts/exporter_audit/payload_candidate_v8_* directory. No rebuild/download
of Gradle/Maven is required. It compiles Java directly with your javac.

It changes IPv4 TCP length to IP total length minus IP/transport headers, and
UDP length to UDP-declared length minus UDP header, in both IPv4 reader paths.
IPv6, flow segmentation, TCP window/header emulation and other legacy logic
are not corrected here. Fragments retain captured-byte fallback with a log
marker: their semantics are NOT validated. Unsupported/truncated packets stop
the experiment, rather than silently approving output.

The runner reads the Tuesday compatibility capture ONCE, streaming packets
and retaining only nine bounded selected examples plus prior TCP context for
UDP. Progress is printed every five seconds. This is another read of the
10.8 GB capture, but not a full Tuesday flow export and not a TShark scan.
No execution-time guarantee is made. Original files, V6/V7 runtimes, model,
threshold and preprocessing are unchanged. The extracted packet fixtures
remain local and are not included in the result ZIP.

The 127 bundled Monday development references are compared using exact core
matching and the frozen 75-feature transformation. Unmatched/ambiguous cases
are failures, not excluded successes. Tuesday's nine examples compare exact
export interval, packet counts, duration and original payload totals only;
they do not establish all-feature parity or independently prove flow identity.

Output to upload: payload_candidate_v8_results.zip, printed at completion.
Its regression_summary.json and tuesday_comparison.json contain results.
A completed run may contain mismatches. This does not imply compatibility.
Do not use this experiment for live inference or replace the frozen exporter.

Local validation:
- Six Python tests passed (padding, invalid UDP length, fragmentation detection,
  extraction/context preservation, and strict unique core comparison).
- Python syntax checks passed.
- Actual existing Java FlowGenerator/BasicFlow core was exercised with decoded
  declared packet lengths on 127 Monday references: 96 exact 75-feature matches,
  31 unmatched by strict core. Native Windows PacketReader was NOT run locally.
- This candidate Java source still requires compilation/native execution on
  Windows. No claim that the candidate fixes all Tuesday discrepancies.

The observed Monday regression means that simple global trailing-byte removal
is unlikely to reproduce both historical CSVs. This experiment measures that
tradeoff; it does not choose rules by dataset day or retune the model.

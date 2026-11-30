# CICFlowMeter legacy candidate v2 — controlled experiment

This is a diagnostic candidate, not a production exporter or a replacement for
the trained model's input adapter. The included 16-packet TCP exchange is a
development fixture selected after examining the original records. Success on
it is not evidence of generalization or full CICIDS2017 compatibility.

## Run on Dinidu's Windows project

Extract this folder under `D:\gnn-cyber-detection\tools`.
Run from an activated PowerShell terminal:

```powershell
Set-Location D:\gnn-cyber-detection
python tools\CICFlowMeter_legacy_candidate_v2\run_experiment.py
```

The runner uses the existing JDK 8 in JAVA_HOME and libraries in:
`tools\first_packet_runtime_20261030_105958_865\CICFlowMeter-4.0`.
It needs no Gradle/Maven downloads and does not use the locked wrapper JAR.

It checks reviewed source hashes, clones `tools\CICFlowMeter-first-packet`,
copies the working runtime, compiles three replacement classes, inserts them
inside a separately created application JAR, exports the supplied tiny fixture, and
compares all available numerical values with two original records.
Each run uses a fresh directory under `artifacts\exporter_audit\legacy_candidate_*`.
The original source, runtime, model, preprocessing, captures and prior outputs
are not changed. No model inference is run.

The optional `--source`, `--runtime`, and `--project-root` arguments accept paths
if your existing folders differ. Do not bypass source hash checks.

## Deliberate changes

1. For IPv4/TCP, packet length includes captured bytes following the TCP header,
   including Ethernet padding. This reproduces an observed historical artifact;
   it is not the correct definition of TCP application payload.
2. A FIN appended to an existing flow ends it. A FIN on the first packet does not
   immediately end the new flow. RST alone does not end this candidate flow.
   Existing timeout behavior is retained and is not validated by this fixture.
3. Aggregate flag columns count only the first packet, with a fixed candidate
   historical serialization order: RST, PSH, ECE, SYN, ACK, FIN, URG, CWR under
   the existing historical column names. This order is a hypothesis supported
   by the SYN and FIN+ACK patterns in this fixture; other flag mappings are
   unvalidated. True first-packet metadata remains unpermuted.
4. The metadata version is `legacy_candidate_v2`, preventing silent mixing with
   the original first-packet exporter outputs.

The initial subflow count changes from 0 to 1, explicitly counting the first
subflow. The existing greater-than-1-second gap rule and integer division are
retained. This is a candidate rule, not a globally validated historical mapping.
Bulk, active/idle calculations, timestamp formatting and preprocessing are not
changed. IPv6, UDP, fragments, truncation, VLAN encapsulation, timeouts,
other endpoints and whole-day processing are outside this experiment's
validated scope. Do not run this candidate on Monday or live captures yet.

## Expected result and limitations

Two flows should match original records 9 and 426718 for the 50 core numerical
fields and eight candidate flag columns. The comparison also checks endpoints,
microsecond start/end metadata and true first-packet flags. Human-readable
Timestamp, Flow ID and Label are excluded; no timezone correction or label
transfer is performed. The original duplicate header column is compared by
its position and mapped to the candidate's single header-length field.

Local Java core testing produced six remaining numerical mismatches: three
backward-bulk values in each record. They are reported,
not suppressed or replaced with constants. Expected status:

`candidate_core_passed_with_remaining_mismatches`

This status permits continuing the audit; it does not approve model inference.
An exit code of zero means only the selected stage's required checks passed.
The report always sets `full_exporter_compatibility_established` to false.

## Verification completed before delivery

- Patched Java sources compiled against jNetPcap 1.4.r1425 and the project's
  matching Commons Math/Lang, Tika and SLF4J versions, using a Linux JDK 21
  compiler with Java 8 source/target settings (not a JDK 8 API compatibility test).
- Actual patched BasicFlow and FlowGenerator classes processed packet fields
  independently decoded from the raw PCAP; the core fixture checks passed and
  the six remaining backward-bulk mismatches were retained.
- The packet reader changes compiled against the actual jNetPcap API.
- Synthetic subflow tests cover the first packet, an exact 1-second gap, and
  a gap greater than 1 second. These test implementation behavior, not historical
  agreement on longer flows. All v1 fixture values outside the four subflow
  columns and profile marker remained unchanged.
- The Windows native packet-reader and runtime path must still be exercised
  on your computer by running the command above. The local core harness did
  not execute jNetPcap's native packet reader.

`checks/` contains the local Java harness, packet input, and result. Its packet
fields were independently decoded from the supplied PCAP, including padding;
this harness is not a replacement PCAP parser for new captures.

Send `candidate_comparison.json` and `flows\endpoint_1031.pcap_Flow.csv` from the
new experiment directory. If compilation/export fails, send the console error
and `compile.log` or `export.log` instead. Do not retrain or change the threshold.

## Windows runner correction (2026-11-27)

The candidate JAR is created at the experiment root, and the copied original
application JAR is excluded from the inference/export classpath. The runner never
renames over the copied JAR, avoiding WinError 5 when it is read-only or locked.
This fix is retained from v1; it does not change the candidate measurements.

## Evidence leading to v2

The user-supplied Windows v1 CSV was independently checked against its report.
Both contained two flows with the same 14 remaining mismatches as the local v1
core test. V2 addresses only the four subflow fields (eight mismatching cells).
It does not force the three backward-bulk fields to zero.

Successful v2 execution is still limited to this development fixture. Broader
original-flow validation is required before any full-day export or model use.

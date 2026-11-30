# First-packet metadata instrumentation v1

This patch is grounded in the three Java files supplied with this project.
It creates `tools/CICFlowMeter-first-packet`; it never patches the original
`tools/CICFlowMeter-master` directory or any model artifacts.

## Scope

The original 84 CSV columns, including Label, remain in their original order.
Eleven metadata columns are appended:

- Export First Packet FIN
- Export First Packet SYN
- Export First Packet RST
- Export First Packet PSH
- Export First Packet ACK
- Export First Packet URG
- Export First Packet CWR
- Export First Packet ECE
- Export Flow Start Unix Us
- Export Flow Last Seen Unix Us
- Export Metadata Version (first_packet_metadata_v1)

Flag order is FIN, SYN, RST, PSH, ACK, URG, CWR, ECE. Snapshots are taken in
BasicFlow.firstPacket and cannot be overwritten by subsequent captures.
The two epoch timestamps are the exporter's existing flowStartTime and
flowLastSeen values; no time shift is added. They do not measure export delay.

Original flag counters, Fwd/Bwd PSH and URG features, direction handling,
timeouts and flow termination are preserved. FlowGenerator.java is hash-checked
and copied unchanged. The metadata flags describe the first packet of each
CURRENT exporter flow. They are not proof that this flow matches a flow from
the legacy CICIDS2017 exporter. No new columns are yet fed to the model.

Inspection found changed FIN/RST flow-closing behavior relative to documented
legacy behavior. Remaining feature and segmentation compatibility must be
verified separately. Use the command-line cfm.bat for this diagnostic export;
GUI behavior with appended metadata has not been validated.

## Install and build

Extract this ZIP into `D:\gnn-cyber-detection\tools\first_packet_patch` so
install_patch.py is directly inside that folder. From project root:

```powershell
python tools\first_packet_patch\install_patch.py --project-root .
Set-Location tools\CICFlowMeter-first-packet
.\gradlew.bat distZip --stacktrace
```

The installer verifies original and patched source SHA-256 fingerprints and
runs a Java 8 snapshot check over all 256 combinations of the eight flag bits,
including rejecting export before capture and preserving the first capture
when different flags are offered later. A Java compiler is required. It stops
before creating a new source copy if the checks fail. An existing destination
directory is never overwritten. --check-only checks hashes without creating files.

## Export the same PCAP

After BUILD SUCCESSFUL:

```powershell
Set-Location D:\gnn-cyber-detection
Expand-Archive -Path tools\CICFlowMeter-first-packet\build\distributions\CICFlowMeter-4.0.zip -DestinationPath tools\CICFlowMeter-first-packet-runtime -ErrorAction Stop
$firstPacketStamp = Get-Date -Format "yyyyMMdd_HHmmss_fff"
$firstPacketOut = "D:\gnn-cyber-detection\data\live\flows\first_packet_$firstPacketStamp"
New-Item -ItemType Directory -Path $firstPacketOut -ErrorAction Stop | Out-Null
Set-Location tools\CICFlowMeter-first-packet-runtime\CICFlowMeter-4.0\bin
.\cfm.bat "D:\gnn-cyber-detection\data\live\pcap\wifi_20261029_163010_compat.pcap" $firstPacketOut
Get-ChildItem $firstPacketOut -Filter *.csv | Select-Object Name, Length, FullName
```

Upload the new CSV and terminal output for the next comparison. Expected
original data-row count is 165 and expected column count is 95. Row order need
not match between Java processes; compare complete original records as a
multiset. No inference is performed at this stage.

## Local verification limits

The delivered Java files were parsed as Java 8 syntax. Static checks confirmed
matching CSV header/append order and that the original BasicFlow source is
recovered exactly after removing only the instrumentation additions.
The installer control flow was checked against a temporary project copy with
its Java-execution hook stubbed, including rejecting modified original sources
and existing destinations. This environment had no
JDK, so Java execution and the complete exporter build must run on your PC.
Successful snapshot tests do not replace the full Gradle build and PCAP export.

Original-source hashes, patched-source hashes and limitations are in
manifest.json; changes.diff shows the two edits to existing source files.

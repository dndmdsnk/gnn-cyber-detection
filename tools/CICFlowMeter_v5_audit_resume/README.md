# Frozen V5 audit resume — same 48 references

This package corrects an overbroad address-only fragment guard for the specific
reviewed Monday capture. It does not rebuild or modify the V5 Java exporter,
change reference selection, refit preprocessing, or run the model.

The uploaded fragment inspection contained 520 IPv4 UDP fragment records across
130 (source, destination, protocol, IP ID) groups. Every group has two distinct
contiguous fragment ranges and byte-identical repeated observations of each
range. The complete byte coverage agrees with the UDP length; all reconstructed
UDP headers target port 88 and none matches a selected endpoint in either
orientation. All observations for each key span at most 69 microseconds.
This establishes a bounded endpoint-scope exception, not transmission counts
or CICFlowMeter fragmentation compatibility.

The old guard stopped on frame 5906: 192.168.10.50:42205 -> 192.168.10.3:88.
Selected reference 493328 is instead 192.168.10.50:36691 -> 192.168.10.3:53.
416 fragment records shared address pairs with the sample, causing the old stop.

## Run on the existing Windows project

Extract this ZIP into D:\gnn-cyber-detection\tools. It creates a new folder named
CICFlowMeter_v5_audit_resume. Leave the stopped audit and old tools unchanged.
From D:\gnn-cyber-detection with the existing venv and JDK 8 configured:

```powershell
python tools\CICFlowMeter_v5_audit_resume\run_audit.py `
  --v5-dir artifacts\exporter_audit\legacy_candidate_v5_20261129_103745_228311 `
  --stopped-audit-dir artifacts\exporter_audit\v5_independent_20261129_105033_435912
```

The runner reads the exact persisted selected_references.json; its bytes are
hash-pinned, checked against the original Monday CSV, and never reselected.
It creates a new v5_independent_resumed_TIMESTAMP output directory. The old
partial fixture is never reused. It streams the full Monday PCAP again, checks
the full source SHA-256 and all reviewed fragment source frame numbers,
timestamps and packet bytes, then invokes the existing frozen V5 JAR.
Unknown/changed/missing fragment records stop the audit before native export.
The original address-level guard is retained for non-reviewed paths.

Upload the v5_independent_results.zip path printed at completion. This contains
all 48 reference outcomes, unmatched/ambiguous cases, raw numeric differences,
frozen 75-feature comparisons, fragment checks, and provenance evidence.

## Limits and validation

Local checks passed for the uploaded fragment evidence, rejection of changed
references/packets, missing/unknown fragments, selected fragmented endpoints,
conflicting overlaps, gaps and wide IP-ID spans. An integration check preserves
UDP and preceding TCP context bytes while omitting only verified fragments.
The existing comparison tests reproduced 25 prior UDP development results,
retained identical context-PCAP bytes, detected ambiguity and feature changes,
and preserved TCP/UDP deduplication.

The Windows native 48-reference audit must still be run on your machine.
Passing these checks does not establish full-capture, graph, inference, IPv6,
or fragmented-flow compatibility. No counts from this selected engineering
sample should be described as live detection accuracy or an ML holdout result.

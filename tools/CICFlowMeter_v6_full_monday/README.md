# Frozen V6 — full Monday export and structural inspection

The submitted independent V6 sample has 48/48 uniquely aligned references with
75/75 exactly equal float32 model inputs (24 TCP, 24 UDP). There is no overlap
with the 76 earlier reference endpoint pairs. Submitted comparison arithmetic,
CSV/fixture/reference hashes and fixture consistency were independently checked.
Raw differences in this sample are limited to the three excluded backward bulk
columns. This is an engineering sample result, not whole-capture approval or
attack detection accuracy. See v6_independent_review.json.

## Next step

Export the entire verified Monday compatibility capture using the same frozen
V6 binary and dependencies. Then inspect its 95-column CSV structure and timing
metadata. Full published-CSV feature/coverage comparison will be a separate step.
No assumption is made that the new export will contain exactly 529,918 rows.

Extract the ZIP into D:\gnn-cyber-detection\tools and run:

```powershell
Set-Location D:\gnn-cyber-detection
python tools\CICFlowMeter_v6_full_monday\run_export.py
```

The existing Java 8 session and venv are sufficient. No package downloads,
compilation, model loading, preprocessing refit or training occur. The runner
finds the unique reviewed V6 build by hash, or accepts --v6-dir if necessary.

The script hashes the full approximately 10 GB PCAP, then supplies all packets
unchanged to the exporter. It creates a new artifacts\exporter_audit\v6_full_monday_TIMESTAMP
folder. Java heap is capped at 2 GiB, so close other memory-heavy programs on an
8 GB machine. Progress lines are throttled; all native output is saved in export.log.
The full capture is processed, so this can take substantially longer than the
small fixture regressions. Do not change the source capture while it runs.

After export, exact packet totals, runtime hashes and source file size/time are
checked. CSV inspection is streaming and reports malformed/empty records,
metadata versions, protocol counts, invalid/negative duration, invalid epoch
values and duration-versus-epoch differences. It does not delete or repair rows.

## Deliverable

Upload only the printed v6_full_monday_summary.zip. It contains export_manifest.json,
full_monday_inspection.json and export_log_tail.txt. Keep the full CSV and full log
locally for the subsequent comparison; do not upload the large CSV yet.
If the process stops, send the error and indicated log tail.

## Boundaries

The known source capture has 520 IPv4 fragment packets. Unlike selected-fixture
audits, this export passes the entire capture unchanged; no fragment filtering
or reviewed-exception mechanism is used. Fragment handling remains unvalidated
and can contribute to differences in the later whole-capture audit.

This step does not establish full feature compatibility, original flow coverage,
graph/window/prediction parity, IPv6 support or live accuracy. It does not assign
labels or a timezone, and does not change the trained model or decision policy.

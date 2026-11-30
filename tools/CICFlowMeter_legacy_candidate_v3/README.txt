CICFlowMeter legacy candidate V3 — isolated experiment

Run on Windows with the same JDK 8 and Python environment:
python tools\CICFlowMeter_legacy_candidate_v3\run_experiment.py

Uses tools/CICFlowMeter-first-packet as the reviewed source and
 tools/first_packet_runtime_20261030_105958_865/CICFlowMeter-4.0 as the base runtime.
Copies both into a fresh audit directory. Compiles three reviewed Java classes
with the existing runtime dependencies. Does not use Gradle/Maven or download
packages. Builds a separate candidate JAR, excluding the base application JAR
from the execution classpath. Existing V1/V2 runs and model artifacts are retained.

Change from V2:
The four getSflow_* getters return whole-flow forward/backward packet/byte totals.
The >1-second gap tracking and Active/Idle update logic remain unchanged.
Metadata profile becomes legacy_candidate_v3.

Rationale and scope:
Training CSV survey: forward/backward subflow packet counts and forward byte
values equal totals for all 1,668,530 original Mon-Wed rows. The 82 backward-byte
exceptions are consistent with printed scientific-notation rounding. Three
selected long Monday reference segments also have subflow values equal to totals,
despite observed >1-second gaps. V2 divides those totals; native Windows outputs
confirmed this discrepancy. V3 is an empirical CSV compatibility profile, not
proof that the complete historical exporter implementation has been recovered.

What is NOT fixed:
Bulk calculations, UDP header lengths/window defaults, or any other calculation.
No hardcoded UDP replacement headers are introduced. Bulk values are not forced
to zero. No data rounding repairs, timestamp shifts, preprocessing refits, model
training or inference are performed. The first-packet flag mapping and previous
V2 changes remain experimental beyond the tested fixtures.

The runner tests the 16-packet exchange and all three long endpoint PCAPs.
These development fixtures informed the changes; they are not independent
held-out compatibility validation. Exported extra segments are retained but
only the five provided original records have reference comparisons.

Local validation (decoded packets -> actual Java flow core):
- Short exchange: both records match required core and candidate flag checks;
  six backward-bulk cell mismatches remain.
- TCP 60537 selected record: three backward-bulk mismatches remain.
- TCP 39778 selected record: all compared numeric columns match.
- UDP 55421 selected record: nine mismatching column positions remain, including
  the duplicated original Fwd Header Length column.
- Across all long output segments, only the four Subflow columns and metadata
  profile changed from V2. Segmentation and all other output fields were unchanged.
- Patch source/hash guards and refusal to overwrite an existing copy tested.

Native Windows V3 execution is still required. Send candidate_v3_results.zip
printed by the runner. Audit completion does not mean full compatibility.

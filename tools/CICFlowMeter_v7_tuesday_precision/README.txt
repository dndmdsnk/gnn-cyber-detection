Tuesday precision diagnostic audit

Run from D:\gnn-cyber-detection:
python tools\CICFlowMeter_v7_tuesday_precision\run_precision_audit.py

Python standard library only; requires existing Tuesday comparison.sqlite and frozen preprocessor. Auto-selects reviewed report by SHA256. Optional --comparison-dir selects its directory. Source database is read-only and hashed before/after. Outputs go to a fresh artifacts/exporter_audit/v7_tuesday_precision_* directory. Allow 3 GiB free space. No exporter rebuild or model inference.

Scientific notation with positive decimal exponent defines an exploratory inclusive half-last-digit rounding interval. Ordinary integers remain exact. Candidate search requires exact directed endpoints, protocol and packet counts; duration and directional byte totals use the intervals. All records in each group participate in uniqueness checks; only mutually unique candidates where both were strictly unmatched are emitted. Labels are reporting-only. Candidates are not validated identities. Groups exceeding 250000 pair comparisons are explicitly unassessed and listed. No arbitrary pairing or silent truncation.

Structural fixture candidates contain first two original/export records per label and remaining feature; no PCAP extraction is performed. Existing strict benchmark and model remain unchanged. Full compatibility is not established by this audit.

Validation: synthetic interval boundaries, exact integer behavior, mutual uniqueness, competing already-matched rows, ambiguity exclusion, strict classification, group caps and output tests passed. Uploaded prior detailed differences reproduce 34709 rounding-consistent and 402 remaining pairs. Full Tuesday DB execution is pending on Windows.

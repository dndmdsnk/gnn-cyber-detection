Monday long-fixture audit — existing V2 exporter only

Save/extract this folder under D:\gnn-cyber-detection\tools.
Run in the existing JDK 8 / Python environment:
python tools\CICFlowMeter_long_fixture_audit\run_long_audit.py

Default candidate experiment:
artifacts\exporter_audit\legacy_candidate_20261127_211925_626456
Override with --candidate-dir if needed; the runner checks the V2 profile and JAR hash.

This package does not patch/recompile Java, refit preprocessing, train a model,
or process the entire Monday capture. It runs three small endpoint PCAPs using
the existing candidate JAR and native Windows libraries. Dependencies are reused;
no downloads are requested. Java logs and CSVs go into a new audit directory.
The copied original application JAR is excluded from the runtime classpath.

Each selected endpoint capture can contain several exported flow segments.
The report compares one packet-derived segment per fixture with the selected
original record, retaining duplicate original column positions. It compares
numeric values using rtol=atol=1e-8, without rounding repairs. Flow ID,
Timestamp text and Label are excluded. Endpoint identity is checked separately.
No global timezone mapping or full exporter compatibility is asserted.

A completed audit may report mismatches or an unmatched segment: retain them.
Upload the generated long_candidate_results.zip for diagnosis.

Local validation: PCAP hashes/counts verified; decoded packet fields passed to
the actual V2 Java flow classes; comparison, profile and alignment checks tested.
The native Windows PacketReader route has not been executed in this environment;
that is the purpose of this run. No exporter fix is included in this package.

# Frozen V7 Tuesday export
Run from the activated project environment:

    python tools\CICFlowMeter_v7_tuesday_export\run_export.py

Uses the existing reviewed V7 candidate JAR and checks all dependency/native DLL hashes. Requires Java 8. No rebuild, model inference, timestamp shift, or training. Verifies Tuesday compatibility PCAP SHA-256 and exporter total of 11,551,954 packets. Uses a 2 GiB Java heap and creates a fresh v7_full_tuesday_* output folder. Reads the complete capture without fragment filtering; Tuesday fragment count is not yet established.

The 95-column CSV inspection records duration and metadata issues without removing rows. Native exports and original published CSV row counts may differ; compatibility is not assumed. Upload v7_full_tuesday_summary.zip, and keep the large CSV locally. Do not run the Monday comparison script on Tuesday.

If multiple frozen V7 builds are found, the script lists them and stops; pass --v7-dir with the intended build directory. Do not bypass hash checks.

Validation: Python compilation and configuration checks passed. Reuses the Monday export/inspection implementation with Tuesday-specific path, packet count, and hash. The full Tuesday native export has not been run in the preparation environment.

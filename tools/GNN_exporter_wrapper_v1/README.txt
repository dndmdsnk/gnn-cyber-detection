GNN experimental exporter wrapper v1

Extract into D:\gnn-cyber-detection\tools. Run:
python tools\GNN_exporter_wrapper_v1\run_wrapper.py

Requires existing reviewed V8 and protocol-guard artifacts and Java 8.
Only the reviewed padding_context.pcap is accepted in this version.
No model inference, live capture, training or changes to existing artifacts.
Each run creates a fresh directory. Upload exporter_wrapper_results.zip.

Local validation: syntax, actual fixture filtering and recorded Windows CSV accounting;
wrapper orchestration tested with recorded output and simulated subprocess failure.
Native Windows execution must be checked on the target laptop.

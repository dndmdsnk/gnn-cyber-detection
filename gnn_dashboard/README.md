# Sentinel — Hybrid GNN detection dashboard

Local offline research prototype for Dinidu's existing project. This package adds only the `gnn_dashboard` folder. It does not replace scripts or contain model checkpoints, datasets, fabricated detection results, or new training code.

## Install and start

Extract the ZIP into `D:\gnn-cyber-detection`. The resulting file must be `D:\gnn-cyber-detection\gnn_dashboard\server.py`.

Run in PowerShell:

```powershell
Set-Location D:\gnn-cyber-detection
& .\.venv\Scripts\python.exe .\gnn_dashboard\server.py
```

Or double-click `gnn_dashboard\START_DASHBOARD.bat`.

The browser opens at http://127.0.0.1:8765. Keep the terminal open while using the dashboard. If the port is occupied, run with `--port 8766`. The server binds only to the local machine. No npm, Streamlit, Flask or internet connection is required for the dashboard; existing NumPy, pandas, PyTorch and PyG installations are required for inference.

## First demonstration

1. Check that every System setup item is green. If a source file changed since the uploaded scripts, send the exact setup message before replacing anything.
2. In Prepared window, select `artifacts/inference_inputs/cicids_intermediate_20261029_082214_718687/input_flows.csv` if available. Equivalent previously verified input copies under `artifacts/csv_inference` are also discovered.
3. Leave internal networks at `192.168.10.0/24` for this dataset example.
4. Confirm the complete-window checkbox, then click Run frozen model.
5. The existing `scripts/predict_prepared_csv.py` runs as a real Python subprocess with CPU inference. The live log appears below the results area.
6. For the unchanged, previously verified July 6 09:20–09:25 input and frozen artifacts, the earlier observed result was 5,357 flows, 434 nodes and 93 flagged flows. These numbers are NOT hard-coded in the dashboard. Compare the actual new result.
7. Filter alert records by IP or port, inspect grouped alerts and scope counts, and download JSON/CSV.
8. Repeat once to check reproducibility on your PC before recording a demo.

## Input contract

Use one complete, label-free, cleaned five-minute simulated-completion window with the model's numeric columns plus source/destination endpoints, `window_start`, `window_end`, `source_file`, and `source_record`. Do not upload raw CICIDS CSVs, raw exporter CSVs or PCAPs. The original inference script validates metadata and uses the frozen preprocessing. The checkbox records caller confirmation; completeness is not independently established by the dashboard.

The UI accepts a prepared CSV upload or discovers existing `input_flows.csv` files. Input limits: 32 MiB and 100,000 rows. An immutable-by-convention snapshot is written to a new run folder before inference. Upload and validation can take a moment before log output begins. Only one model subprocess is started at a time.

## Saved artifacts

- Dashboard input snapshot, inference.log, dashboard_results.json: `artifacts/dashboard_runs/<timestamp>/`
- Existing inference script output: `artifacts/csv_inference/prepared_csv_<timestamp>/`
- Original inputs, model weights, preprocessing parameters and decision threshold are not modified.

The alert table displays up to 500 filtered alerts; the groups table displays up to 500 groups. Downloaded JSON includes all alerts and groups. Downloaded alert CSV includes all flagged flows, even when a filter is active. Attack scores for unflagged flows are not available from the current inference script; only their total is shown. Source data is escaped as text in the UI. Exported CSV neutralizes leading spreadsheet formula characters.

## Interpretation and research limitations

This is offline recorded-traffic inference, not validated live network monitoring. Flags are model predictions, not confirmed incidents. No attack-family classification, remediation or blocking is performed. Internal/external means membership in the configured CIDRs; outside a CIDR does not necessarily mean public internet. Grouping uses window boundaries, source/destination IP, protocol and destination port. Changing CIDRs changes annotations, not model predictions. Use the complete frozen graph window; partial windows can change graph context and predictions.

The model and threshold remain the trained baseline. Exporter compatibility investigations remain experimental and are separate from this prepared-CSV demo.

## Validation completed here

Nine Python tests passed: snapshot handling, complete-window confirmation, label rejection, unknown-path rejection, output totals, zero alerts, grouping, CIDR scope, and subprocess command/output integration using mocked inference. HTTP smoke checks and JavaScript syntax checks were run. Actual trained-model execution is pending on the user's Windows machine; the checkpoint and PyTorch are not installed in the development workspace. Browser rendering automation could not run because a usable Chromium binary was unavailable here. No fabricated scores are shipped.

Run backend tests:

```powershell
& .\.venv\Scripts\python.exe .\gnn_dashboard\test_dashboard.py
```

If detection fails, send the displayed error and Inference log. Missing inputs can be supplied via the prepared CSV upload. Do not refit preprocessing or change the threshold to make the demo pass. Stop the dashboard with Ctrl+C after inference finishes; do not close the terminal during an active run.

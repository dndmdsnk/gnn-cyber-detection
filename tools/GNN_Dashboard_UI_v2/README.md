# Sentinel dashboard UI v2

UI-only update for GNN Dashboard v1. Does not change Python inference, model weights, preprocessing, decision threshold, or the server.

## Install

Save the ZIP under `D:\gnn-cyber-detection`. Extract it into `tools` with a fresh destination, then run:

```powershell
& .\.venv\Scripts\python.exe tools\GNN_Dashboard_UI_v2\upgrade_ui.py
```

The installer requires the existing v1 dashboard. It backs up the current HTML under `gnn_dashboard/ui_backups/<timestamp>/`, replaces only `web/index.html`, and checks that server.py has not changed.

If the dashboard server is running, no restart is needed: press Ctrl+F5 in its browser tab. Otherwise run:

```powershell
& .\.venv\Scripts\python.exe gnn_dashboard\server.py
```

## Changes

- Sidebar navigation and a clearer investigation workspace.
- Responsive panels with constrained widths and wrapped file paths.
- Short input names in the selector; full selected path below it.
- Readiness summary with expandable setup details.
- Flow/group tabs, 25-record pagination, search, and sorting.
- Flagged-flow ratio chart and network-scope bars based on actual results.
- Frozen-policy details, elapsed wait timer, log following, and evidence downloads.
- Clear upload precedence with a remove-upload action.
- No fictional metrics, injected alerts, or fake detection progress percentage.

The elapsed timer measures dashboard wait time, not a model performance benchmark. A refreshed page during inference begins a new local wait timer. Final duration comes from the backend result. The displayed threshold is rounded to nine decimal places; its full precision remains in provenance, downloads and backend decisions.

## Rollback

Copy the backed-up `index.html` from the path printed by the installer to `gnn_dashboard/web/index.html`, then press Ctrl+F5.

## Scope

Prepared label-free single-window CSV replay only. Live network detection and raw exporter compatibility remain outside this UI update. Existing input and inference validations remain in the backend. CSV download always includes all flagged flows regardless of selected tab/filter; JSON contains all groups and provenance.

## Validation

JavaScript syntax, DOM/state tests with synthetic fixtures, pagination/filtering/group views, zero-alert handling and backup installation checks passed. These fixtures are test-only and are not included in the application. Browser visual rendering was not verified here because a usable browser binary was unavailable and its download was blocked. Model inference is unchanged and was not rerun in this environment.

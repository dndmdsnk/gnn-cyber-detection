"""Run the frozen hybrid GNN on one prepared CICIDS2017 replay window.

Input must contain a complete simulated-completion window. This script
does not perform raw timestamp interpretation, cleaning, or live capture.
Place it in the project's scripts directory.
"""

import argparse
import hashlib
import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch

from check_csv_inference import (
    ROOT, CHECKPOINT, POLICY, graph_from_clean_flows,
    load_preprocessor, sha256_file,
)
from hybrid_gnn import HybridEdgeGNN


def integer_column(frame, name, minimum, maximum=None):
    values = pd.to_numeric(frame[name], errors="raise").to_numpy(dtype=np.float64)
    bad = ~np.isfinite(values) | (values != np.floor(values)) | (values < minimum)
    if maximum is not None:
        bad |= values > maximum
    if bad.any():
        raise ValueError(f"Invalid integer metadata: {name}")
    return values.astype(np.int64)


def validate_window(frame):
    if frame.empty:
        raise ValueError("Input CSV contains no flows")
    if frame["window_start"].nunique() != 1 or frame["window_end"].nunique() != 1:
        raise ValueError("Input must contain exactly one five-minute window")
    start_text = str(frame["window_start"].iloc[0])
    end_text = str(frame["window_end"].iloc[0])
    start = datetime.strptime(start_text, "%Y-%m-%d %H:%M:%S")
    end = datetime.strptime(end_text, "%Y-%m-%d %H:%M:%S")
    if start.second or start.minute % 5 or end != start + timedelta(minutes=5):
        raise ValueError("Invalid five-minute window boundaries")
    records = integer_column(frame, "source_record", 1)
    files = frame["source_file"].to_numpy(dtype=str)
    if any(not value.strip() for value in files):
        raise ValueError("Missing source_file")
    keys = list(zip(files, records.tolist()))
    if len(set(keys)) != len(keys):
        raise ValueError("Repeated flow provenance")
    return start_text, end_text, records


def save_json(path, value):
    temporary = path.with_suffix(path.suffix + ".partial")
    temporary.write_text(
        json.dumps(value, indent=2, allow_nan=False), encoding="utf-8"
    )
    temporary.replace(path)


@torch.no_grad()
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--device", choices=["cpu", "cuda", "auto"], default="cpu")
    args = parser.parse_args()
    input_path = (ROOT / args.input).resolve()
    config, preprocessor_hash = load_preprocessor()
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    checkpoint_hash = sha256_file(CHECKPOINT)
    policy_hash = sha256_file(POLICY)
    if checkpoint_hash != policy["checkpoint_sha256"]:
        raise ValueError("Frozen checkpoint hash mismatch")
    if preprocessor_hash != policy["preprocessor_sha256"]:
        raise ValueError("Frozen preprocessor hash mismatch")
    if policy["comparison"] != "attack_score >= threshold":
        raise ValueError("Unsupported frozen threshold comparison")
    threshold = float(policy["threshold"])
    if not np.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Invalid frozen threshold")

    checkpoint = torch.load(CHECKPOINT, map_location="cpu", weights_only=True)
    if checkpoint["epoch"] != policy["checkpoint_epoch"]:
        raise ValueError("Frozen checkpoint epoch mismatch")
    if checkpoint.get("model_type", "hybrid_gnn") != "hybrid_gnn":
        raise ValueError("Expected hybrid_gnn checkpoint")

    required = list(dict.fromkeys([
        *config["input_features"], "Source IP", "Destination IP",
        "Source Port", "Destination Port", "Protocol",
        "window_start", "window_end", "source_file", "source_record",
    ]))
    header = pd.read_csv(input_path, nrows=0).columns.tolist()
    if {"Label", "target_binary", "split"} & set(header):
        raise ValueError("Use a prepared label-free CSV")
    missing = sorted(set(required) - set(header))
    if missing:
        raise ValueError(f"Missing prepared input columns: {missing}")
    input_hash = sha256_file(input_path)
    frame = pd.read_csv(
        input_path, usecols=required, dtype=str,
        keep_default_na=False, encoding="utf-8",
    )
    if sha256_file(input_path) != input_hash:
        raise ValueError("Input CSV changed while being read")
    start, end, records = validate_window(frame)
    source_ports = integer_column(frame, "Source Port", 0, 65535)
    destination_ports = integer_column(frame, "Destination Port", 0, 65535)
    protocols = integer_column(frame, "Protocol", 0, 255)

    device_name = args.device
    if device_name == "auto":
        device_name = "cuda" if torch.cuda.is_available() else "cpu"
    if device_name == "cuda" and not torch.cuda.is_available():
        raise ValueError("CUDA requested but unavailable; use --device cpu")
    device = torch.device(device_name)

    print(f"Device: {device}")
    print(f"Window: {start} -> {end}")
    print(f"Prepared flow records: {len(frame):,}")
    print("Applying frozen preprocessing and building graph...", flush=True)
    graph, _ = graph_from_clean_flows(frame, config)
    graph = graph.to(device)
    model = HybridEdgeGNN(**checkpoint["model_config"]).to(device)
    model.load_state_dict(checkpoint["model_state_dict"], strict=True)
    model.eval()
    print("Running frozen model...", flush=True)
    logits = model(graph.x, graph.edge_index, graph.edge_attr)
    if logits.shape != (len(frame), 2) or not torch.isfinite(logits).all():
        raise ValueError("Invalid model output")
    scores = torch.softmax(logits, dim=1)[:, 1].to(torch.float64).cpu().numpy()
    flagged = np.flatnonzero(scores >= threshold)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    output_dir = ROOT / "artifacts/csv_inference" / f"prepared_csv_{stamp}"
    output_dir.mkdir(parents=True, exist_ok=False)
    copy_path = output_dir / "input_flows.csv"
    shutil.copyfile(input_path, copy_path)
    if sha256_file(copy_path) != input_hash:
        raise ValueError("Copied input CSV hash mismatch")
    processed_at = datetime.now(timezone.utc).isoformat()
    event_time_basis = "simulated completion window; dataset timezone unassigned"
    alert_path = output_dir / "alerts.jsonl"
    temporary = output_dir / "alerts.jsonl.partial"
    with temporary.open("w", encoding="utf-8") as handle:
        for position in flagged:
            position = int(position)
            row = frame.iloc[position]
            identity = (
                f"prepared_csv_replay|{checkpoint_hash}|{policy_hash}|"
                f"{input_hash}|{position}"
            )
            alert = {
                "schema_version": "1.0",
                "alert_id": hashlib.sha256(identity.encode("utf-8")).hexdigest(),
                "mode": "prepared_csv_replay",
                "event_type": "suspicious_flow", "prediction": "ATTACK",
                "attack_score": float(scores[position]), "threshold": threshold,
                "model_type": "hybrid_gnn", "checkpoint_epoch": int(checkpoint["epoch"]),
                "checkpoint_sha256": checkpoint_hash,
                "decision_policy_sha256": policy_hash,
                "preprocessor_sha256": preprocessor_hash,
                "input_csv_sha256": input_hash,
                "window_start": start, "window_end": end,
                "event_time_basis": event_time_basis,
                "processed_at_utc": processed_at,
                "source_ip": str(row["Source IP"]),
                "destination_ip": str(row["Destination IP"]),
                "source_port": int(source_ports[position]),
                "destination_port": int(destination_ports[position]),
                "protocol": int(protocols[position]),
                "source_file": str(row["source_file"]),
                "source_record": int(records[position]),
                "input_row_position": position,
            }
            handle.write(json.dumps(alert, allow_nan=False) + "\n")
    temporary.replace(alert_path)
    summary = {
        "status": "passed", "mode": "prepared_csv_replay",
        "window_start": start, "window_end": end,
        "input_rows": len(frame), "nodes": int(graph.num_nodes),
        "flagged_flows": len(flagged), "unflagged_flows": len(frame) - len(flagged),
        "model_type": "hybrid_gnn", "checkpoint_epoch": int(checkpoint["epoch"]),
        "checkpoint_sha256": checkpoint_hash,
        "decision_policy_sha256": policy_hash,
        "preprocessor_sha256": preprocessor_hash,
        "input_csv_sha256": input_hash, "threshold": threshold,
        "device": str(device), "event_time_basis": event_time_basis,
        "window_completeness": "Caller must supply the complete window; not independently verified here.",
        "ground_truth_required": False, "preprocessing_refitted": False,
        "optimizer_updates": 0, "source_csv": str(input_path),
        "input_csv": str(copy_path), "alert_file": str(alert_path),
    }
    save_json(output_dir / "summary.json", summary)
    print("\nPREPARED CSV INFERENCE COMPLETE")
    print(json.dumps(summary, indent=2, allow_nan=False))
    print(f"\nResults saved: {output_dir}")


if __name__ == "__main__":
    main()

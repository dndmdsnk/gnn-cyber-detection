import argparse
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch

from check_csv_inference import (
    CLEAN_DIR,
    CHECKPOINT,
    POLICY,
    ROOT,
    graph_from_clean_flows,
    load_preprocessor,
    sha256_file,
)
from hybrid_gnn import HybridEdgeGNN


def save_json(path, value):
    path.write_text(
        json.dumps(value, indent=2, allow_nan=False),
        encoding="utf-8",
    )


def collect_window(start, end, config):
    required = list(dict.fromkeys([
        *config["input_features"],
        "Source IP",
        "Destination IP",
        "Source Port",
        "Destination Port",
        "Protocol",
        "window_start",
        "window_end",
        "source_file",
        "source_record",
    ]))

    paths = sorted(CLEAN_DIR.glob("*.csv"))

    if not paths:
        raise FileNotFoundError(
            f"No cleaned CSV files found: {CLEAN_DIR}"
        )

    parts = []

    for index, path in enumerate(paths, start=1):
        print(
            f"Scanning CSV {index}/{len(paths)}: {path.name}",
            flush=True,
        )

        for chunk in pd.read_csv(
            path,
            usecols=required,
            dtype=str,
            keep_default_na=False,
            encoding="utf-8",
            chunksize=20_000,
        ):
            selected = chunk.loc[
                chunk["window_start"].eq(start)
            ].copy()

            if selected.empty:
                continue

            if not selected["window_end"].eq(end).all():
                raise ValueError("Window end mismatch")

            parts.append(selected)

    if not parts:
        raise ValueError(f"No flows found for window {start}")

    frame = pd.concat(parts, ignore_index=True)

    if frame.duplicated(
        subset=["source_file", "source_record"]
    ).any():
        raise ValueError("Repeated flow provenance detected")

    # Explicitly fix the exported column order.
    return frame.loc[:, required]


def integer_column(frame, name, minimum, maximum=None):
    values = pd.to_numeric(
        frame[name],
        errors="raise",
    ).to_numpy(dtype=np.float64)

    invalid = (
        ~np.isfinite(values)
        | (values != np.floor(values))
        | (values < minimum)
    )

    if maximum is not None:
        invalid |= values > maximum

    if invalid.any():
        raise ValueError(f"Invalid values in {name}")

    return values.astype(np.int64)


@torch.no_grad()
def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--window-start",
        default="2017-07-06 09:20:00",
    )

    args = parser.parse_args()

    start_time = datetime.strptime(
        args.window_start,
        "%Y-%m-%d %H:%M:%S",
    )

    if start_time.second != 0 or start_time.minute % 5 != 0:
        raise ValueError(
            "Window start must align with a five-minute boundary"
        )

    start = start_time.strftime("%Y-%m-%d %H:%M:%S")
    end = (start_time + timedelta(minutes=5)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    config, preprocessor_hash = load_preprocessor()

    policy = json.loads(
        POLICY.read_text(encoding="utf-8")
    )

    checkpoint_hash = sha256_file(CHECKPOINT)
    policy_hash = sha256_file(POLICY)

    if checkpoint_hash != policy["checkpoint_sha256"]:
        raise ValueError("Frozen checkpoint hash mismatch")

    if preprocessor_hash != policy["preprocessor_sha256"]:
        raise ValueError("Frozen preprocessor hash mismatch")

    threshold = float(policy["threshold"])

    if not np.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Invalid decision threshold")

    checkpoint = torch.load(
        CHECKPOINT,
        map_location="cpu",
        weights_only=True,
    )

    if checkpoint["epoch"] != policy["checkpoint_epoch"]:
        raise ValueError("Frozen checkpoint epoch mismatch")

    if checkpoint.get("model_type", "hybrid_gnn") != "hybrid_gnn":
        raise ValueError("Expected the frozen hybrid GNN")

    print(f"Collecting complete window: {start} -> {end}")

    frame = collect_window(start, end, config)

    run_stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    output_dir = (
        ROOT
        / "artifacts/csv_inference"
        / f"hybrid_gnn_{run_stamp}"
    )

    output_dir.mkdir(parents=True, exist_ok=False)

    input_path = output_dir / "input_flows.csv"

    frame.to_csv(
        input_path,
        index=False,
        encoding="utf-8",
    )

    # Inference now reads the exported label-free CSV.
    incoming = pd.read_csv(
        input_path,
        dtype=str,
        keep_default_na=False,
        encoding="utf-8",
    )

    if {"Label", "target_binary", "split"} & set(incoming.columns):
        raise ValueError("Unexpected label or split columns")

    source_ports = integer_column(
        incoming, "Source Port", 0, 65535
    )

    destination_ports = integer_column(
        incoming, "Destination Port", 0, 65535
    )

    protocols = integer_column(
        incoming, "Protocol", 0, 255
    )

    source_records = integer_column(
        incoming, "source_record", 1
    )

    print("Applying frozen preprocessing and building graph...")

    graph, _ = graph_from_clean_flows(incoming, config)

    model = HybridEdgeGNN(**checkpoint["model_config"])

    model.load_state_dict(
        checkpoint["model_state_dict"],
        strict=True,
    )

    model.eval()

    print("Running frozen model on CPU...", flush=True)

    logits = model(
        graph.x,
        graph.edge_index,
        graph.edge_attr,
    )

    if logits.shape != (len(incoming), 2):
        raise ValueError("Unexpected model output shape")

    if not torch.isfinite(logits).all():
        raise ValueError("Nonfinite model outputs")

    scores = (
        torch.softmax(logits, dim=1)[:, 1]
        .to(torch.float64)
        .cpu()
        .numpy()
    )

    flagged_positions = np.flatnonzero(scores >= threshold)

    input_hash = sha256_file(input_path)

    processed_at = datetime.now(timezone.utc).isoformat()

    alerts_path = output_dir / "alerts.jsonl"
    temporary_alerts = output_dir / "alerts.jsonl.partial"

    with temporary_alerts.open("w", encoding="utf-8") as handle:
        for position in flagged_positions:
            position = int(position)
            row = incoming.iloc[position]

            identity = (
                f"clean_csv_window_replay|{checkpoint_hash}|"
                f"{policy_hash}|{input_hash}|{position}"
            )

            alert = {
                "schema_version": "1.0",
                "alert_id": hashlib.sha256(
                    identity.encode("utf-8")
                ).hexdigest(),
                "mode": "clean_csv_window_replay",
                "event_type": "suspicious_flow",
                "prediction": "ATTACK",
                "attack_score": float(scores[position]),
                "threshold": threshold,
                "model_type": "hybrid_gnn",
                "checkpoint_epoch": int(checkpoint["epoch"]),
                "checkpoint_sha256": checkpoint_hash,
                "decision_policy_sha256": policy_hash,
                "preprocessor_sha256": preprocessor_hash,
                "input_csv_sha256": input_hash,
                "window_start": start,
                "window_end": end,
                "event_time_basis": (
                    "simulated completion window; "
                    "dataset timezone unassigned"
                ),
                "processed_at_utc": processed_at,
                "source_ip": str(row["Source IP"]),
                "destination_ip": str(row["Destination IP"]),
                "source_port": int(source_ports[position]),
                "destination_port": int(
                    destination_ports[position]
                ),
                "protocol": int(protocols[position]),
                "source_file": str(row["source_file"]),
                "source_record": int(source_records[position]),
                "input_row_position": position,
            }

            handle.write(
                json.dumps(alert, allow_nan=False) + "\n"
            )

    temporary_alerts.replace(alerts_path)

    summary = {
        "status": "passed",
        "mode": "clean_csv_window_replay",
        "window_start": start,
        "window_end": end,
        "input_rows": len(incoming),
        "nodes": int(graph.num_nodes),
        "flagged_flows": int(len(flagged_positions)),
        "unflagged_flows": int(
            len(incoming) - len(flagged_positions)
        ),
        "threshold": threshold,
        "model_type": "hybrid_gnn",
        "checkpoint_epoch": int(checkpoint["epoch"]),
        "checkpoint_sha256": checkpoint_hash,
        "decision_policy_sha256": policy_hash,
        "preprocessor_sha256": preprocessor_hash,
        "input_csv_sha256": input_hash,
        "ground_truth_required": False,
        "preprocessing_refitted": False,
        "optimizer_updates": 0,
        "input_csv": str(input_path),
        "alert_file": str(alerts_path),
    }

    save_json(output_dir / "summary.json", summary)

    print("\nCSV WINDOW INFERENCE COMPLETE")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
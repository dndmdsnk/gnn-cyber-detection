import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import torch
from torch_geometric.data import Data

from select_model_threshold import MODEL_CLASSES
from train_hybrid import GRAPH_DIR, MANIFEST_PATH, save_json


ROOT = Path(__file__).resolve().parents[1]


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@torch.no_grad()
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument(
        "--split",
        choices=["train", "validation", "test"],
        default="validation",
    )
    parser.add_argument(
        "--max-windows",
        type=int,
        default=0,
        help="0 processes all windows in the selected split",
    )
    parser.add_argument(
        "--device",
        choices=["auto", "cpu", "cuda"],
        default="auto",
    )
    args = parser.parse_args()

    if args.max_windows < 0:
        raise ValueError("--max-windows must be nonnegative")

    if args.device == "cuda" and not torch.cuda.is_available():
        raise ValueError("CUDA unavailable; use --device cpu")

    use_cuda = (
        args.device == "cuda"
        or (
            args.device == "auto"
            and torch.cuda.is_available()
        )
    )
    device = torch.device("cuda" if use_cuda else "cpu")

    run_dir = (ROOT / args.run_dir).resolve()
    checkpoint_path = run_dir / "best.pt"
    policy_path = run_dir / "decision_threshold.json"

    checkpoint_hash = sha256_file(checkpoint_path)
    policy_hash = sha256_file(policy_path)
    policy = json.loads(policy_path.read_text(encoding="utf-8"))

    if policy["selected_on"] != "validation":
        raise ValueError("Expected a validation-selected threshold")
    if policy["comparison"] != "attack_score >= threshold":
        raise ValueError("Unexpected decision rule")
    if checkpoint_hash != policy["checkpoint_sha256"]:
        raise ValueError("Checkpoint changed after threshold selection")

    threshold = float(policy["threshold"])
    if not np.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Invalid threshold")

    checkpoint = torch.load(
        checkpoint_path,
        map_location="cpu",
        weights_only=True,
    )
    configuration = checkpoint["configuration"]

    model_type = checkpoint.get(
        "model_type",
        configuration.get("model_type", "hybrid_gnn"),
    )
    if model_type not in MODEL_CLASSES:
        raise ValueError(f"Unsupported model: {model_type}")

    if policy.get("model_type", "hybrid_gnn") != model_type:
        raise ValueError("Model type and threshold policy disagree")
    if int(checkpoint["epoch"]) != int(policy["checkpoint_epoch"]):
        raise ValueError("Checkpoint epoch and policy disagree")

    manifest_bytes = MANIFEST_PATH.read_bytes()
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    manifest = json.loads(manifest_bytes)

    if (
        manifest_hash != policy["graph_manifest_sha256"]
        or manifest_hash != configuration["graph_manifest_sha256"]
    ):
        raise ValueError("Graph manifest fingerprint mismatch")

    preprocessing_hash = manifest["preprocessor_sha256"]
    if (
        preprocessing_hash != policy["preprocessor_sha256"]
        or preprocessing_hash != configuration["preprocessor_sha256"]
    ):
        raise ValueError("Preprocessing fingerprint mismatch")

    model = MODEL_CLASSES[model_type](
        **checkpoint["model_config"]
    ).to(device)
    model.load_state_dict(
        checkpoint["model_state_dict"], strict=True
    )
    model.eval()

    entries = sorted(
        [
            entry for entry in manifest["graphs"]
            if entry["split"] == args.split
        ],
        key=lambda entry: entry["window_start"],
    )
    if not entries:
        raise ValueError("No graphs found for selected split")

    if len({entry["file"] for entry in entries}) != len(entries):
        raise ValueError("Repeated graph in replay manifest")

    if args.max_windows:
        entries = entries[:args.max_windows]

    replay_name = (
        f"{model_type}_{args.split}_"
        + datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    )
    output_dir = ROOT / "artifacts/replay" / replay_name
    output_dir.mkdir(parents=True, exist_ok=False)

    alert_path = output_dir / "alerts.jsonl"
    temporary = alert_path.with_suffix(".jsonl.partial")

    total_flows = 0
    total_alerts = 0
    window_results = []

    print(f"Mode: offline graph replay")
    print(f"Model: {model_type}")
    print(f"Device: {device}")
    print(f"Threshold: {threshold}")
    print(f"Windows: {len(entries)}", flush=True)

    with temporary.open("w", encoding="utf-8") as handle:
        for window_number, entry in enumerate(entries, start=1):
            payload = torch.load(
                GRAPH_DIR / entry["file"],
                map_location="cpu",
                weights_only=True,
            )
            metadata = payload["metadata"]
            stored_graph = payload["graph"]

            if metadata["split"] != args.split:
                raise ValueError("Replay split mismatch")
            if metadata["window_start"] != entry["window_start"]:
                raise ValueError("Replay window mismatch")
            if (
                metadata["preprocessor_sha256"]
                != preprocessing_hash
            ):
                raise ValueError("Graph preprocessing mismatch")

            # Construct an inference-only graph.
            # edge_y and original attack labels are not used.
            graph = Data(
                x=stored_graph["x"],
                edge_index=stored_graph["edge_index"],
                edge_attr=stored_graph["edge_attr"],
            ).to(device)
            graph.validate(raise_on_error=True)

            edge_count = int(graph.num_edges)
            node_ips = metadata["node_ips"]

            if edge_count != int(entry["edges"]):
                raise ValueError("Flow count mismatch")
            if len(node_ips) != int(graph.num_nodes):
                raise ValueError("Node IP mapping mismatch")

            for key in (
                "source_file",
                "source_record",
                "source_port",
                "destination_port",
                "protocol",
            ):
                if len(metadata[key]) != edge_count:
                    raise ValueError(f"Metadata alignment failed: {key}")

            if (
                not torch.isfinite(graph.x).all().item()
                or not torch.isfinite(graph.edge_attr).all().item()
            ):
                raise ValueError("Nonfinite input features")

            logits = model(
                graph.x, graph.edge_index, graph.edge_attr
            )
            if tuple(logits.shape) != (edge_count, 2):
                raise ValueError("Unexpected prediction shape")
            if not torch.isfinite(logits).all().item():
                raise ValueError("Nonfinite predictions")

            scores = (
                torch.softmax(logits, dim=1)[:, 1]
                .cpu().numpy().astype(np.float64)
            )
            flagged = np.flatnonzero(scores >= threshold)
            endpoints = graph.edge_index.cpu().numpy()

            processed_at = datetime.now(timezone.utc).isoformat()

            for edge_position in flagged:
                position = int(edge_position)
                source_node = int(endpoints[0, position])
                destination_node = int(endpoints[1, position])

                identity = (
                    f"{checkpoint_hash}|{policy_hash}|"
                    f"{entry['file']}|{position}"
                )
                alert_id = hashlib.sha256(
                    identity.encode("utf-8")
                ).hexdigest()

                alert = {
                    "schema_version": "1.0",
                    "alert_id": alert_id,
                    "mode": "offline_graph_replay",
                    "event_type": "suspicious_flow",
                    "prediction": "ATTACK",
                    "attack_score": float(scores[position]),
                    "threshold": threshold,
                    "model_type": model_type,
                    "checkpoint_epoch": int(checkpoint["epoch"]),
                    "checkpoint_sha256": checkpoint_hash,
                    "decision_policy_sha256": policy_hash,
                    "window_start": metadata["window_start"],
                    "window_end": metadata["window_end"],
                    "event_time_basis": (
                        "simulated completion window; "
                        "dataset timezone unassigned"
                    ),
                    "processed_at_utc": processed_at,
                    "source_ip": str(node_ips[source_node]),
                    "destination_ip": str(node_ips[destination_node]),
                    "source_port": int(
                        metadata["source_port"][position]
                    ),
                    "destination_port": int(
                        metadata["destination_port"][position]
                    ),
                    "protocol": int(metadata["protocol"][position]),
                    "source_file": metadata["source_file"][position],
                    "source_record": int(
                        metadata["source_record"][position]
                    ),
                    "graph_file": entry["file"],
                    "edge_position": position,
                }

                handle.write(
                    json.dumps(alert, ensure_ascii=False, allow_nan=False)
                    + "\n"
                )

            total_flows += edge_count
            total_alerts += len(flagged)
            window_results.append({
                "window_start": metadata["window_start"],
                "window_end": metadata["window_end"],
                "flows": edge_count,
                "flagged_flows": len(flagged),
            })

            print(
                f"[{window_number}/{len(entries)}] "
                f"{metadata['window_start']} "
                f"flows={edge_count:,} alerts={len(flagged):,}",
                flush=True,
            )

            del graph, logits, payload, stored_graph

    expected_flows = sum(int(entry["edges"]) for entry in entries)
    if total_flows != expected_flows:
        raise ValueError("Replay flow accounting failed")

    temporary.replace(alert_path)

    summary = {
        "mode": "offline_graph_replay",
        "model_type": model_type,
        "checkpoint_epoch": int(checkpoint["epoch"]),
        "checkpoint_sha256": checkpoint_hash,
        "decision_policy_sha256": policy_hash,
        "graph_manifest_sha256": manifest_hash,
        "preprocessor_sha256": preprocessing_hash,
        "split": args.split,
        "threshold": threshold,
        "windows_processed": len(entries),
        "flows_processed": total_flows,
        "flagged_flows": total_alerts,
        "unflagged_flows": total_flows - total_alerts,
        "ground_truth_used_for_predictions": False,
        "alert_file": str(alert_path),
        "windows": window_results,
    }

    save_json(output_dir / "replay_summary.json", summary)
    save_json(output_dir / "decision_threshold.json", policy)

    print("\nOFFLINE REPLAY COMPLETE")
    print(f"Windows processed: {len(entries)}")
    print(f"Flows processed: {total_flows:,}")
    print(f"Flagged flows: {total_alerts:,}")
    print(f"Alerts: {alert_path}")
    print(f"Summary: {output_dir / 'replay_summary.json'}")


if __name__ == "__main__":
    main()
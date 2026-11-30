import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import (
    average_precision_score,
    precision_recall_curve,
    roc_auc_score,
)
from torch_geometric.data import Data

from context_mlp import ContextMLP
from edge_mlp import EdgeMLP
from hybrid_gnn import HybridEdgeGNN
from select_threshold import metrics_at_threshold
from train_hybrid import GRAPH_DIR, MANIFEST_PATH, save_json


ROOT = Path(__file__).resolve().parents[1]

MODEL_CLASSES = {
    "hybrid_gnn": HybridEdgeGNN,
    "edge_mlp": EdgeMLP,
    "context_mlp": ContextMLP,
}


@torch.no_grad()
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument(
        "--device",
        choices=["auto", "cpu", "cuda"],
        default="auto",
    )
    args = parser.parse_args()

    run_dir = (ROOT / args.run_dir).resolve()
    checkpoint_path = run_dir / "best.pt"

    if not checkpoint_path.is_file():
        raise FileNotFoundError(checkpoint_path)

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

    checkpoint_hash = hashlib.sha256(
        checkpoint_path.read_bytes()
    ).hexdigest()

    checkpoint = torch.load(
        checkpoint_path,
        map_location="cpu",
        weights_only=True,
    )
    configuration = checkpoint["configuration"]

    # Original hybrid checkpoints did not store model_type.
    model_type = checkpoint.get(
        "model_type",
        configuration.get("model_type", "hybrid_gnn"),
    )
    if model_type not in MODEL_CLASSES:
        raise ValueError(f"Unsupported model type: {model_type}")

    manifest_bytes = MANIFEST_PATH.read_bytes()
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    manifest = json.loads(manifest_bytes)

    if manifest_hash != configuration["graph_manifest_sha256"]:
        raise ValueError("Graph manifest changed")
    if (
        manifest["preprocessor_sha256"]
        != configuration["preprocessor_sha256"]
    ):
        raise ValueError("Preprocessing fingerprint changed")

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
            if entry["split"] == "validation"
        ],
        key=lambda entry: entry["window_start"],
    )
    if len(entries) != 98:
        raise ValueError("Expected 98 validation graphs")
    if len({entry["file"] for entry in entries}) != 98:
        raise ValueError("Repeated validation graph")

    target_parts = []
    score_parts = []
    label_parts = []
    graph_id_parts = []
    edge_position_parts = []

    print(f"Device: {device}")
    print(f"Model: {model_type}")
    print(f"Checkpoint epoch: {checkpoint['epoch']}", flush=True)

    for index, entry in enumerate(entries):
        payload = torch.load(
            GRAPH_DIR / entry["file"],
            map_location="cpu",
            weights_only=True,
        )
        metadata = payload["metadata"]

        if metadata["split"] != "validation":
            raise ValueError("Nonvalidation graph encountered")
        if metadata["window_start"] != entry["window_start"]:
            raise ValueError("Graph window mismatch")
        if (
            metadata["preprocessor_sha256"]
            != configuration["preprocessor_sha256"]
        ):
            raise ValueError("Graph preprocessing mismatch")

        graph = Data.from_dict(payload["graph"]).to(device)
        graph.validate(raise_on_error=True)

        logits = model(
            graph.x, graph.edge_index, graph.edge_attr
        )
        if tuple(logits.shape) != (int(entry["edges"]), 2):
            raise ValueError("Output shape mismatch")
        if not torch.isfinite(logits).all().item():
            raise ValueError("Nonfinite logits")

        targets = graph.edge_y.cpu().numpy()
        scores = (
            torch.softmax(logits, dim=1)[:, 1]
            .cpu().numpy().astype(np.float64)
        )
        labels = np.asarray(
            metadata["original_labels"], dtype=str
        )

        if not np.array_equal(
            targets, (labels != "BENIGN").astype(np.int64)
        ):
            raise ValueError("Label alignment failed")
        if int(targets.sum()) != int(entry["attack_edges"]):
            raise ValueError("Graph attack count mismatch")

        target_parts.append(targets)
        score_parts.append(scores)
        label_parts.append(labels)
        graph_id_parts.append(
            np.full(len(targets), index, dtype=np.int32)
        )
        edge_position_parts.append(
            np.arange(len(targets), dtype=np.int32)
        )

        if (index + 1) % 10 == 0 or index + 1 == len(entries):
            print(
                f"Validation graphs: {index + 1}/{len(entries)}",
                flush=True,
            )

        del graph, logits, payload

    y = np.concatenate(target_parts)
    scores = np.concatenate(score_parts)
    labels = np.concatenate(label_parts)

    if len(y) != 458_953 or int(y.sum()) != 2_216:
        raise ValueError("Validation record counts changed")

    precision, recall, thresholds = precision_recall_curve(
        y, scores
    )
    denominator = precision[:-1] + recall[:-1]
    f1 = np.divide(
        2 * precision[:-1] * recall[:-1],
        denominator,
        out=np.zeros_like(denominator),
        where=denominator > 0,
    )

    # Final precision/recall point has no corresponding threshold.
    # Thresholds are ascending, so the last tied index is highest.
    best_index = int(
        np.flatnonzero(f1 == f1.max())[-1]
    )
    threshold = float(thresholds[best_index])

    baseline = metrics_at_threshold(
        y, scores, labels, 0.5
    )
    selected = metrics_at_threshold(
        y, scores, labels, threshold
    )

    report = {
        "model_type": model_type,
        "checkpoint_epoch": int(checkpoint["epoch"]),
        "checkpoint_sha256": checkpoint_hash,
        "selection_split": "validation",
        "rows": len(y),
        "attack_rows": int(y.sum()),
        "average_precision": float(
            average_precision_score(y, scores)
        ),
        "roc_auc": float(roc_auc_score(y, scores)),
        "selection_rule": (
            "Maximum validation binary F1; highest threshold "
            "when F1 values tie exactly."
        ),
        "baseline_0_5": baseline,
        "selected": selected,
    }

    policy = {
        "model_type": model_type,
        "threshold": threshold,
        "comparison": "attack_score >= threshold",
        "selected_on": "validation",
        "criterion": "maximum binary F1",
        "checkpoint_epoch": int(checkpoint["epoch"]),
        "checkpoint_sha256": checkpoint_hash,
        "preprocessor_sha256": manifest["preprocessor_sha256"],
        "graph_manifest_sha256": manifest_hash,
    }

    score_path = run_dir / "validation_scores.npz"
    temporary = score_path.with_suffix(".npz.partial")

    with temporary.open("wb") as handle:
        np.savez_compressed(
            handle,
            y=y,
            score=scores,
            original_label=labels,
            graph_id=np.concatenate(graph_id_parts),
            edge_position=np.concatenate(edge_position_parts),
            graph_files=np.asarray(
                [entry["file"] for entry in entries], dtype=str
            ),
            checkpoint_sha256=np.asarray(checkpoint_hash),
            graph_manifest_sha256=np.asarray(manifest_hash),
        )
    temporary.replace(score_path)

    save_json(run_dir / "threshold_report.json", report)
    save_json(run_dir / "decision_threshold.json", policy)

    print("\nMODEL THRESHOLD SELECTION COMPLETE")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nReports saved in: {run_dir}")


if __name__ == "__main__":
    main()
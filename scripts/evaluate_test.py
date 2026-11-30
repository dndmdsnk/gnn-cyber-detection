import hashlib
import json
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import (
    average_precision_score,
    roc_auc_score,
)
from torch_geometric.data import Data

from hybrid_gnn import HybridEdgeGNN
from select_threshold import metrics_at_threshold
from train_hybrid import GRAPH_DIR, MANIFEST_PATH, save_json


ROOT = Path(__file__).resolve().parents[1]
RUN_DIR = (
    ROOT
    / "artifacts/training/hybrid_20261023_170426_614753"
)
CHECKPOINT_PATH = RUN_DIR / "best.pt"
POLICY_PATH = RUN_DIR / "decision_threshold.json"

EXPECTED_LABEL_COUNTS = {
    "BENIGN": 414_275,
    "Bot": 1_966,
    "DDoS": 128_027,
    "PortScan": 158_930,
}


@torch.no_grad()
def main():
    device = torch.device(
        "cuda" if torch.cuda.is_available() else "cpu"
    )

    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))

    if policy["selected_on"] != "validation":
        raise ValueError("Threshold must have been selected on validation")
    if policy["comparison"] != "attack_score >= threshold":
        raise ValueError("Unexpected threshold comparison")

    threshold = float(policy["threshold"])
    if not np.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Invalid saved threshold")

    checkpoint_hash = hashlib.sha256(
        CHECKPOINT_PATH.read_bytes()
    ).hexdigest()

    if checkpoint_hash != policy["checkpoint_sha256"]:
        raise ValueError(
            "Checkpoint changed after threshold selection"
        )

    checkpoint = torch.load(
        CHECKPOINT_PATH,
        map_location="cpu",
        weights_only=True,
    )
    if int(checkpoint["epoch"]) != int(policy["checkpoint_epoch"]):
        raise ValueError("Checkpoint epoch and threshold policy disagree")

    manifest_bytes = MANIFEST_PATH.read_bytes()
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    manifest = json.loads(manifest_bytes)

    if manifest_hash != policy["graph_manifest_sha256"]:
        raise ValueError("Graph manifest changed")
    if (
        manifest_hash
        != checkpoint["configuration"]["graph_manifest_sha256"]
    ):
        raise ValueError("Checkpoint graph manifest mismatch")
    if (
        manifest["preprocessor_sha256"]
        != policy["preprocessor_sha256"]
        or manifest["preprocessor_sha256"]
        != checkpoint["configuration"]["preprocessor_sha256"]
    ):
        raise ValueError("Preprocessing fingerprint mismatch")

    entries = sorted(
        [
            entry for entry in manifest["graphs"]
            if entry["split"] == "test"
        ],
        key=lambda entry: entry["window_start"],
    )
    if len(entries) != 97:
        raise ValueError("Expected 97 test graphs")
    if len({entry["file"] for entry in entries}) != 97:
        raise ValueError("Repeated graph in test manifest")

    model = HybridEdgeGNN(**checkpoint["model_config"]).to(device)
    model.load_state_dict(checkpoint["model_state_dict"], strict=True)
    model.eval()

    target_parts = []
    score_parts = []
    label_parts = []
    graph_id_parts = []
    edge_position_parts = []

    print(f"Device: {device}")
    print(f"Frozen checkpoint epoch: {checkpoint['epoch']}")
    print(f"Frozen threshold: {threshold}", flush=True)

    for index, entry in enumerate(entries):
        payload = torch.load(
            GRAPH_DIR / entry["file"],
            map_location="cpu",
            weights_only=True,
        )
        metadata = payload["metadata"]

        if metadata["split"] != "test":
            raise ValueError("Nontest graph encountered")
        if metadata["window_start"] != entry["window_start"]:
            raise ValueError("Graph window mismatch")
        if (
            metadata["preprocessor_sha256"]
            != policy["preprocessor_sha256"]
        ):
            raise ValueError("Graph preprocessing mismatch")

        graph = Data.from_dict(payload["graph"]).to(device)
        graph.validate(raise_on_error=True)

        logits = model(
            graph.x, graph.edge_index, graph.edge_attr
        )
        if tuple(logits.shape) != (int(entry["edges"]), 2):
            raise ValueError("Test output shape mismatch")
        if not torch.isfinite(logits).all().item():
            raise ValueError("Nonfinite test logits")

        y = graph.edge_y.cpu().numpy()
        scores = (
            torch.softmax(logits, dim=1)[:, 1]
            .cpu().numpy().astype(np.float64)
        )
        labels = np.asarray(metadata["original_labels"], dtype=str)

        if not np.array_equal(
            y, (labels != "BENIGN").astype(np.int64)
        ):
            raise ValueError("Test label alignment failed")
        if int(y.sum()) != int(entry["attack_edges"]):
            raise ValueError("Test attack count mismatch")

        target_parts.append(y)
        score_parts.append(scores)
        label_parts.append(labels)
        graph_id_parts.append(
            np.full(len(y), index, dtype=np.int32)
        )
        edge_position_parts.append(
            np.arange(len(y), dtype=np.int32)
        )

        if (index + 1) % 10 == 0 or index + 1 == len(entries):
            print(
                f"Test graphs: {index + 1}/{len(entries)}",
                flush=True,
            )

        del graph, logits, payload

    y = np.concatenate(target_parts)
    scores = np.concatenate(score_parts)
    labels = np.concatenate(label_parts)

    unique_labels, counts = np.unique(labels, return_counts=True)
    observed_counts = {
        str(label): int(count)
        for label, count in zip(unique_labels, counts)
    }

    if (
        len(y) != 703_198
        or int(y.sum()) != 288_923
        or observed_counts != EXPECTED_LABEL_COUNTS
    ):
        raise ValueError("Test dataset counts differ from the audits")

    metrics = metrics_at_threshold(
        y, scores, labels, threshold
    )
    matrix = np.asarray(metrics["confusion_matrix"])
    tn, fp, fn, tp = (int(value) for value in matrix.ravel())

    report = {
        "evaluation_split": "test",
        "checkpoint_epoch": int(checkpoint["epoch"]),
        "checkpoint_sha256": checkpoint_hash,
        "graph_manifest_sha256": manifest_hash,
        "preprocessor_sha256": policy["preprocessor_sha256"],
        "threshold_selected_on": "validation",
        "graph_count": len(entries),
        "rows": len(y),
        "attack_rows": int(y.sum()),
        "original_label_counts": observed_counts,
        "average_precision": float(
            average_precision_score(y, scores)
        ),
        "roc_auc": float(roc_auc_score(y, scores)),
        "accuracy": (tn + tp) / len(y),
        "balanced_accuracy": (
            tp / (tp + fn) + tn / (tn + fp)
        ) / 2,
        "metrics_at_frozen_threshold": metrics,
    }

    score_path = RUN_DIR / "test_scores.npz"
    temporary = score_path.with_suffix(".npz.partial")
    with temporary.open("wb") as handle:
        np.savez_compressed(
            handle,
            y=y,
            score=scores,
            predicted_attack=(scores >= threshold).astype(np.int8),
            original_label=labels,
            graph_id=np.concatenate(graph_id_parts),
            edge_position=np.concatenate(edge_position_parts),
            graph_files=np.asarray(
                [entry["file"] for entry in entries], dtype=str
            ),
        )
    temporary.replace(score_path)

    report_path = RUN_DIR / "test_report.json"
    save_json(report_path, report)

    print("\nFROZEN BASELINE TEST EVALUATION COMPLETE")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nReport saved: {report_path}")


if __name__ == "__main__":
    main()
import argparse
import hashlib
import json
import random
from datetime import datetime
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)
from torch.nn import functional as F
from torch_geometric.data import Data

from hybrid_gnn import HybridEdgeGNN
from reduced_features import load_schema, reduce_graph, SCHEMA, SCHEMA_SHA


ROOT = Path(__file__).resolve().parents[2]
GRAPH_DIR = ROOT / "data/graphs/cicids2017"
MANIFEST_PATH = GRAPH_DIR / "graph_manifest.json"


def save_json(path, value):
    temporary = path.with_suffix(".json.partial")
    temporary.write_text(
        json.dumps(value, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    temporary.replace(path)


def save_checkpoint(path, value):
    temporary = path.with_suffix(".pt.partial")
    torch.save(value, temporary)
    temporary.replace(path)


def load_graph(entry, manifest, device):
    payload = torch.load(
        GRAPH_DIR / entry["file"],
        map_location="cpu",
        weights_only=True,
    )
    metadata = payload["metadata"]

    if metadata["split"] != entry["split"]:
        raise ValueError("Graph split mismatch")
    if metadata["preprocessor_sha256"] != manifest["preprocessor_sha256"]:
        raise ValueError("Graph preprocessing fingerprint mismatch")

    graph = Data.from_dict(payload["graph"])

    if int(graph.num_edges) != int(entry["edges"]):
        raise ValueError("Graph edge count mismatch")
    if int(graph.edge_y.sum()) != int(entry["attack_edges"]):
        raise ValueError("Graph attack count mismatch")

    graph = reduce_graph(graph, metadata)
    return graph.to(device)


def train_epoch(model, entries, manifest, optimizer, weights, device):
    model.train()
    order = list(entries)
    random.shuffle(order)

    total_numerator = 0.0
    total_denominator = 0.0
    completed = 0
    accumulation = 4

    for offset in range(0, len(order), accumulation):
        group = order[offset:offset + accumulation]

        denominator = sum(
            entry["benign_edges"] * weights[0].item()
            + entry["attack_edges"] * weights[1].item()
            for entry in group
        )
        if denominator <= 0:
            raise ValueError("Invalid training loss denominator")

        optimizer.zero_grad(set_to_none=True)

        for entry in group:
            graph = load_graph(entry, manifest, device)

            logits = model(
                graph.x, graph.edge_index, graph.edge_attr
            )
            numerator = F.cross_entropy(
                logits,
                graph.edge_y,
                weight=weights,
                reduction="sum",
            )

            if not torch.isfinite(numerator).item():
                raise ValueError(
                    f"Nonfinite training loss: {entry['file']}"
                )

            (numerator / denominator).backward()
            total_numerator += float(numerator.detach().item())
            completed += 1

            del graph, logits, numerator

        torch.nn.utils.clip_grad_norm_(
            model.parameters(),
            max_norm=5.0,
            error_if_nonfinite=True,
        )
        optimizer.step()
        total_denominator += denominator

        print(
            f"  Training graphs: {completed}/{len(order)}",
            flush=True,
        )

    return total_numerator / total_denominator


@torch.no_grad()
def validate(model, entries, manifest, device):
    model.eval()
    targets = []
    scores = []
    loss_sum = 0.0
    rows = 0

    for index, entry in enumerate(entries, start=1):
        graph = load_graph(entry, manifest, device)
        logits = model(
            graph.x, graph.edge_index, graph.edge_attr
        )

        if not torch.isfinite(logits).all().item():
            raise ValueError(
                f"Nonfinite validation logits: {entry['file']}"
            )

        loss_sum += float(F.cross_entropy(
            logits, graph.edge_y, reduction="sum"
        ).item())
        rows += int(graph.num_edges)

        targets.append(graph.edge_y.cpu().numpy())
        scores.append(
            torch.softmax(logits, dim=1)[:, 1].cpu().numpy()
        )

        if index % 10 == 0 or index == len(entries):
            print(
                f"  Validation graphs: {index}/{len(entries)}",
                flush=True,
            )

        del graph, logits

    y = np.concatenate(targets)
    probability = np.concatenate(scores)
    predicted = (probability >= 0.5).astype(np.int64)

    if rows != 458_953 or int(y.sum()) != 2_216:
        raise ValueError("Validation row or attack counts changed")

    precision, recall, f1, _ = precision_recall_fscore_support(
        y,
        predicted,
        average="binary",
        zero_division=0,
    )
    matrix = confusion_matrix(y, predicted, labels=[0, 1])
    tn, fp, fn, tp = matrix.ravel()

    metrics = {
        "unweighted_cross_entropy": loss_sum / rows,
        "threshold": 0.5,
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "false_positive_rate": float(fp / (fp + tn)),
        "roc_auc": float(roc_auc_score(y, probability)),
        "average_precision": float(
            average_precision_score(y, probability)
        ),
        "confusion_matrix": matrix.tolist(),
        "confusion_matrix_layout": "[[TN, FP], [FN, TP]]",
        "rows": rows,
        "attack_rows": int(y.sum()),
    }
    return metrics


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--epochs", type=int, default=10)
    parser.add_argument(
        "--device", choices=["cpu", "cuda", "auto"], default="auto"
    )
    parser.add_argument("--patience", type=int, default=3)
    args = parser.parse_args()
    if args.patience < 1: raise ValueError("Patience must be positive")
    load_schema(ROOT)

    if args.epochs < 1:
        raise ValueError("Epoch count must be positive")
    if args.device == "cuda" and not torch.cuda.is_available():
        raise ValueError("CUDA is unavailable; use --device cpu")

    device = torch.device(
        "cuda" if (
            args.device == "cuda"
            or (args.device == "auto" and torch.cuda.is_available())
        ) else "cpu"
    )

    random.seed(42)
    np.random.seed(42)
    torch.manual_seed(42)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(42)

    manifest_bytes = MANIFEST_PATH.read_bytes()
    manifest = json.loads(manifest_bytes)

    if manifest["preprocessor_sha256"] != SCHEMA["parent_preprocessor_sha256"]:
        raise ValueError("Manifest preprocessing fingerprint differs")

    training = [
        entry for entry in manifest["graphs"]
        if entry["split"] == "train"
    ]
    validation = sorted(
        [
            entry for entry in manifest["graphs"]
            if entry["split"] == "validation"
        ],
        key=lambda entry: entry["window_start"],
    )

    if len(training) != 299 or len(validation) != 98:
        raise ValueError("Unexpected graph counts")

    benign = sum(entry["benign_edges"] for entry in training)
    attacks = sum(entry["attack_edges"] for entry in training)
    total = benign + attacks

    if (total, attacks) != (1_668_477, 266_507):
        raise ValueError("Unexpected training label counts")

    weights = torch.tensor(
        [total / (2 * benign), total / (2 * attacks)],
        dtype=torch.float32,
        device=device,
    )

    model_config = {
        "node_features": SCHEMA["node_feature_count"],
        "edge_features": len(SCHEMA["edge_features"]),
        "hidden": 32,
        "dropout": 0.2,
    }
    model = HybridEdgeGNN(**model_config).to(device)
    optimizer = torch.optim.AdamW(
        model.parameters(), lr=0.001, weight_decay=0.0001
    )

    run_name = datetime.now().strftime("hybrid_reduced_%Y%m%d_%H%M%S_%f")
    run_dir = ROOT / "artifacts/training" / run_name
    run_dir.mkdir(parents=True, exist_ok=False)

    save_json(run_dir / "feature_schema.json", SCHEMA)
    configuration = {
        "experiment": SCHEMA["experiment"],
        "source_sha256": {name: hashlib.sha256((Path(__file__).parent / name).read_bytes()).hexdigest() for name in ("train_reduced_hybrid.py", "hybrid_gnn.py", "reduced_features.py")},
        "feature_schema_sha256": SCHEMA_SHA,
        "patience": args.patience,
        "baseline_checkpoint_loaded": False,
        "model": model_config,
        "seed": 42,
        "epochs": args.epochs,
        "device": str(device),
        "learning_rate": 0.001,
        "weight_decay": 0.0001,
        "gradient_accumulation_graphs": 4,
        "class_weights": weights.cpu().tolist(),
        "preprocessor_sha256": manifest["preprocessor_sha256"],
        "graph_manifest_sha256": hashlib.sha256(
            manifest_bytes
        ).hexdigest(),
        "torch_version": str(torch.__version__),
    }
    save_json(run_dir / "config.json", configuration)

    history = []
    best_ap = -1.0
    stale_epochs = 0

    print(f"Device: {device}")
    print(f"Class weights: {weights.cpu().tolist()}")
    print(f"Run directory: {run_dir}", flush=True)

    for epoch in range(1, args.epochs + 1):
        print(f"\nEPOCH {epoch}/{args.epochs}", flush=True)

        training_loss = train_epoch(
            model, training, manifest, optimizer, weights, device
        )
        metrics = validate(
            model, validation, manifest, device
        )

        record = {
            "epoch": epoch,
            "training_weighted_cross_entropy": training_loss,
            "validation": metrics,
        }
        history.append(record)

        improved = metrics["average_precision"] > best_ap
        if improved:
            best_ap = metrics["average_precision"]
            stale_epochs = 0
        else:
            stale_epochs += 1

        checkpoint = {
            "epoch": epoch,
            "model_config": model_config,
            "model_state_dict": model.state_dict(),
            "optimizer_state_dict": optimizer.state_dict(),
            "best_validation_average_precision": best_ap,
            "configuration": configuration,
        }
        save_checkpoint(run_dir / "last.pt", checkpoint)
        if improved:
            save_checkpoint(run_dir / "best.pt", checkpoint)

        save_json(run_dir / "history.json", history)
        print(json.dumps(record, indent=2), flush=True)
        if stale_epochs >= args.patience:
            print("EARLY STOPPING: validation AP did not improve", flush=True)
            break

    print("\nTRAINING RUN COMPLETE")
    print(f"Best validation AP: {best_ap:.6f}")
    print(f"Results and checkpoints: {run_dir}")


if __name__ == "__main__":
    main()
import argparse
import hashlib
import json
import random
from datetime import datetime
from pathlib import Path

import numpy as np
import torch

from context_mlp import ContextMLP
from edge_mlp import EdgeMLP
from train_hybrid import (
    MANIFEST_PATH,
    save_checkpoint,
    save_json,
    train_epoch,
    validate,
)


ROOT = Path(__file__).resolve().parents[1]


def set_seed(seed):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)

    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def create_model(model_type, device):
    if model_type == "edge_mlp":
        model_config = {
            "edge_features": 75,
            "hidden": 128,
            "dropout": 0.2,
        }
        model = EdgeMLP(**model_config)
        description = "75 flow features only"

    elif model_type == "context_mlp":
        model_config = {
            "node_features": 152,
            "edge_features": 75,
            "hidden": 32,
            "dropout": 0.2,
        }
        model = ContextMLP(**model_config)
        description = (
            "152 node features and 75 flow features, "
            "attention pooling, no learned message passing"
        )

    else:
        raise ValueError(f"Unsupported model type: {model_type}")

    return model.to(device), model_config, description


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--model",
        choices=["edge_mlp", "context_mlp"],
        default="edge_mlp",
    )
    parser.add_argument("--epochs", type=int, default=10)
    parser.add_argument("--patience", type=int, default=3)
    parser.add_argument(
        "--device",
        choices=["auto", "cpu", "cuda"],
        default="auto",
    )

    args = parser.parse_args()

    if args.epochs < 1:
        raise ValueError("Epoch count must be positive")

    if args.patience < 1:
        raise ValueError("Patience must be positive")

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

    set_seed(42)

    if not MANIFEST_PATH.is_file():
        raise FileNotFoundError(
            f"Graph manifest not found: {MANIFEST_PATH}"
        )

    manifest_bytes = MANIFEST_PATH.read_bytes()
    manifest = json.loads(manifest_bytes)

    if (
        manifest["node_feature_count"] != 152
        or manifest["edge_feature_count"] != 75
    ):
        raise ValueError("Unexpected graph feature dimensions")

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
        raise ValueError("Unexpected training or validation graph count")

    for split_name, entries in (
        ("train", training),
        ("validation", validation),
    ):
        names = [entry["file"] for entry in entries]
        if len(names) != len(set(names)):
            raise ValueError(
                f"Repeated graph in {split_name} manifest"
            )

    benign = sum(
        int(entry["benign_edges"]) for entry in training
    )
    attacks = sum(
        int(entry["attack_edges"]) for entry in training
    )
    total = benign + attacks

    if (total, attacks) != (1_668_477, 266_507):
        raise ValueError("Unexpected training label counts")

    validation_rows = sum(
        int(entry["edges"]) for entry in validation
    )
    validation_attacks = sum(
        int(entry["attack_edges"]) for entry in validation
    )

    if (validation_rows, validation_attacks) != (458_953, 2_216):
        raise ValueError("Unexpected validation label counts")

    weights = torch.tensor(
        [
            total / (2 * benign),
            total / (2 * attacks),
        ],
        dtype=torch.float32,
        device=device,
    )

    model, model_config, description = create_model(
        args.model, device
    )

    optimizer = torch.optim.AdamW(
        model.parameters(),
        lr=0.001,
        weight_decay=0.0001,
    )

    run_name = (
        f"{args.model}_"
        + datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    )
    run_dir = ROOT / "artifacts/training" / run_name
    run_dir.mkdir(parents=True, exist_ok=False)

    parameter_count = sum(
        parameter.numel()
        for parameter in model.parameters()
    )

    configuration = {
        "model_type": args.model,
        "model": model_config,
        "parameter_count": parameter_count,
        "seed": 42,
        "epoch_seed_policy": "42 + epoch",
        "maximum_epochs": args.epochs,
        "patience": args.patience,
        "device": str(device),
        "learning_rate": 0.001,
        "weight_decay": 0.0001,
        "gradient_accumulation_graphs": 4,
        "class_weights": weights.cpu().tolist(),
        "input_description": description,
        "preprocessor_sha256": manifest["preprocessor_sha256"],
        "graph_manifest_sha256": hashlib.sha256(
            manifest_bytes
        ).hexdigest(),
        "torch_version": str(torch.__version__),
    }

    save_json(run_dir / "config.json", configuration)

    history = []
    best_ap = -1.0
    best_epoch = None
    wait = 0
    stopped_early = False

    print(f"Device: {device}")
    print(f"Model: {args.model}")
    print(f"Parameters: {parameter_count:,}")
    print(f"Inputs: {description}")
    print(f"Class weights: {weights.cpu().tolist()}")
    print(f"Run directory: {run_dir}", flush=True)

    for epoch in range(1, args.epochs + 1):
        epoch_seed = 42 + epoch
        set_seed(epoch_seed)

        print(
            f"\nEPOCH {epoch}/{args.epochs}",
            flush=True,
        )

        training_loss = train_epoch(
            model,
            training,
            manifest,
            optimizer,
            weights,
            device,
        )

        metrics = validate(
            model,
            validation,
            manifest,
            device,
        )

        record = {
            "epoch": epoch,
            "epoch_seed": epoch_seed,
            "training_weighted_cross_entropy": training_loss,
            "validation": metrics,
        }
        history.append(record)

        improved = metrics["average_precision"] > best_ap

        if improved:
            best_ap = float(metrics["average_precision"])
            best_epoch = epoch
            wait = 0
        else:
            wait += 1

        checkpoint = {
            "model_type": args.model,
            "epoch": epoch,
            "model_config": model_config,
            "model_state_dict": model.state_dict(),
            "optimizer_state_dict": optimizer.state_dict(),
            "best_validation_average_precision": best_ap,
            "configuration": configuration,
            "history": history,
            "early_stopping_wait": wait,
        }

        if improved:
            save_checkpoint(
                run_dir / "best.pt",
                checkpoint,
            )

        save_checkpoint(
            run_dir / "last.pt",
            checkpoint,
        )
        save_json(
            run_dir / "history.json",
            history,
        )

        print(
            json.dumps(record, indent=2),
            flush=True,
        )
        print(
            f"Best validation AP: {best_ap:.6f} "
            f"at epoch {best_epoch}; "
            f"patience: {wait}/{args.patience}",
            flush=True,
        )

        if wait >= args.patience:
            stopped_early = True
            print(
                "Early stopping triggered.",
                flush=True,
            )
            break

    best_record = next(
        record for record in history
        if record["epoch"] == best_epoch
    )

    summary = {
        "model_type": args.model,
        "parameter_count": parameter_count,
        "last_completed_epoch": history[-1]["epoch"],
        "best_epoch": best_epoch,
        "best_validation_average_precision": best_ap,
        "best_epoch_validation": best_record["validation"],
        "stopped_early": stopped_early,
        "best_checkpoint": str(run_dir / "best.pt"),
    }

    save_json(
        run_dir / "training_summary.json",
        summary,
    )

    print(f"\n{args.model.upper()} TRAINING COMPLETE")
    print(json.dumps(summary, indent=2))
    print(f"\nResults saved in: {run_dir}")


if __name__ == "__main__":
    main()
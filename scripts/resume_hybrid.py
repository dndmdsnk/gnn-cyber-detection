import argparse
import hashlib
import json
import random
from pathlib import Path

import torch

from hybrid_gnn import HybridEdgeGNN
from train_hybrid import (
    MANIFEST_PATH,
    save_checkpoint,
    save_json,
    train_epoch,
    validate,
)


ROOT = Path(__file__).resolve().parents[1]

DEFAULT_CHECKPOINT = (
    ROOT
    / "artifacts/training"
    / "hybrid_20261023_170426_614753"
    / "last.pt"
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--checkpoint",
        type=Path,
        default=DEFAULT_CHECKPOINT,
    )
    parser.add_argument("--epochs", type=int, default=10)
    parser.add_argument("--patience", type=int, default=3)
    parser.add_argument(
        "--device",
        choices=["auto", "cpu", "cuda"],
        default="auto",
    )
    args = parser.parse_args()

    if args.patience < 1:
        raise ValueError("Patience must be at least 1")

    checkpoint_path = args.checkpoint.resolve()
    if not checkpoint_path.is_file():
        raise FileNotFoundError(
            f"Checkpoint not found: {checkpoint_path}"
        )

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

    checkpoint = torch.load(
        checkpoint_path,
        map_location="cpu",
        weights_only=True,
    )

    completed_epoch = int(checkpoint["epoch"])
    if args.epochs <= completed_epoch:
        raise ValueError(
            f"Already completed epoch {completed_epoch}. "
            "--epochs must specify a larger TOTAL epoch count."
        )

    configuration = checkpoint["configuration"]
    manifest_bytes = MANIFEST_PATH.read_bytes()
    manifest = json.loads(manifest_bytes)

    current_hash = hashlib.sha256(manifest_bytes).hexdigest()
    if current_hash != configuration["graph_manifest_sha256"]:
        raise ValueError(
            "Graph manifest differs from the original training run"
        )
    if (
        manifest["preprocessor_sha256"]
        != configuration["preprocessor_sha256"]
    ):
        raise ValueError("Preprocessing fingerprint changed")

    if configuration["gradient_accumulation_graphs"] != 4:
        raise ValueError("Expected accumulation over 4 graphs")

    run_dir = checkpoint_path.parent
    history_path = run_dir / "history.json"
    best_path = run_dir / "best.pt"

    # New checkpoints embed history, allowing recovery if a run
    # stops between saving its checkpoint and history.json.
    history = checkpoint.get("history")
    if history is None:
        history = json.loads(
            history_path.read_text(encoding="utf-8")
        )

    history = [
        record for record in history
        if int(record["epoch"]) <= completed_epoch
    ]
    if not history or int(history[-1]["epoch"]) != completed_epoch:
        raise ValueError("History does not match the resume checkpoint")

    if not best_path.is_file():
        raise FileNotFoundError(
            f"Existing best checkpoint not found: {best_path}"
        )

    best_checkpoint = torch.load(
        best_path,
        map_location="cpu",
        weights_only=True,
    )
    if (
        best_checkpoint["configuration"]["graph_manifest_sha256"]
        != current_hash
    ):
        raise ValueError("Best checkpoint belongs to another dataset")

    best_record = max(
        history,
        key=lambda record: record["validation"]["average_precision"],
    )
    best_ap = float(
        best_record["validation"]["average_precision"]
    )
    best_epoch = int(best_record["epoch"])

    if int(best_checkpoint["epoch"]) != best_epoch:
        raise ValueError(
            "best.pt and history disagree; inspect before continuing"
        )

    wait = completed_epoch - best_epoch
    del best_checkpoint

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

    model_config = checkpoint["model_config"]
    model = HybridEdgeGNN(**model_config).to(device)
    model.load_state_dict(
        checkpoint["model_state_dict"], strict=True
    )

    optimizer = torch.optim.AdamW(
        model.parameters(),
        lr=configuration["learning_rate"],
        weight_decay=configuration["weight_decay"],
    )
    optimizer.load_state_dict(
        checkpoint["optimizer_state_dict"]
    )

    weights = torch.tensor(
        configuration["class_weights"],
        dtype=torch.float32,
        device=device,
    )
    del checkpoint

    print(f"Device: {device}")
    print(f"Resuming after epoch: {completed_epoch}")
    print(f"Target TOTAL epochs: {args.epochs}")
    print(f"Existing best epoch: {best_epoch}")
    print(f"Existing best validation AP: {best_ap:.6f}")
    print(f"Run directory: {run_dir}", flush=True)

    stopped_early = False

    for epoch in range(completed_epoch + 1, args.epochs + 1):
        if wait >= args.patience:
            stopped_early = True
            print("Early-stopping patience already reached.")
            break

        # Epoch 1 did not save random-generator states.
        # Use an explicit seed for each continuation epoch.
        epoch_seed = int(configuration["seed"]) + epoch
        random.seed(epoch_seed)
        torch.manual_seed(epoch_seed)
        if torch.cuda.is_available():
            torch.cuda.manual_seed_all(epoch_seed)

        print(f"\nEPOCH {epoch}/{args.epochs}", flush=True)

        training_loss = train_epoch(
            model,
            training,
            manifest,
            optimizer,
            weights,
            device,
        )
        metrics = validate(
            model, validation, manifest, device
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

        updated_checkpoint = {
            "epoch": epoch,
            "model_config": model_config,
            "model_state_dict": model.state_dict(),
            "optimizer_state_dict": optimizer.state_dict(),
            "best_validation_average_precision": best_ap,
            "configuration": configuration,
            "history": history,
            "early_stopping_wait": wait,
            "continuation": {
                "target_total_epochs": args.epochs,
                "patience": args.patience,
                "device": str(device),
                "seed_policy": "original seed + epoch number",
            },
        }

        # Preserve each completed continuation epoch.
        save_checkpoint(
            run_dir / f"epoch_{epoch:03d}.pt",
            updated_checkpoint,
        )

        if improved:
            save_checkpoint(best_path, updated_checkpoint)

        save_checkpoint(
            run_dir / "last.pt", updated_checkpoint
        )
        save_json(history_path, history)

        print(json.dumps(record, indent=2), flush=True)
        print(
            f"Best AP: {best_ap:.6f} at epoch {best_epoch}; "
            f"patience: {wait}/{args.patience}",
            flush=True,
        )

        if wait >= args.patience:
            stopped_early = True
            print("Early stopping triggered.", flush=True)
            break

    summary = {
        "last_completed_epoch": int(history[-1]["epoch"]),
        "best_epoch": best_epoch,
        "best_validation_average_precision": best_ap,
        "stopped_early": stopped_early,
        "best_checkpoint": str(best_path),
        "target_total_epochs": args.epochs,
        "patience": args.patience,
    }
    save_json(run_dir / "resume_summary.json", summary)

    print("\nCONTINUED TRAINING COMPLETE")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
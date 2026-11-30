import hashlib
import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch_geometric.data import Data

from hybrid_gnn import HybridEdgeGNN
from inference_graph import build_inference_graph
from transform_numeric_features import transform


ROOT = Path(__file__).resolve().parents[1]

CLEAN_DIR = ROOT / "data/processed/cicids2017/clean_inputs"

PARAMETERS = (
    ROOT / "artifacts/preprocessing/numeric_preprocessor.json"
)

EXAMPLE_GRAPH = (
    ROOT
    / "data/graphs/cicids2017/examples/first_training_graph.pt"
)

RUN_DIR = (
    ROOT
    / "artifacts/training/hybrid_20261023_170426_614753"
)

CHECKPOINT = RUN_DIR / "best.pt"
POLICY = RUN_DIR / "decision_threshold.json"


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)

    return digest.hexdigest()


def load_preprocessor():
    raw = PARAMETERS.read_bytes()
    config = json.loads(raw)
    fingerprint = hashlib.sha256(raw).hexdigest()

    if config["fitted_split"] != "train":
        raise ValueError("Preprocessor was not fitted on training data")

    if config["training_rows"] != 1_668_477:
        raise ValueError("Unexpected preprocessor training row count")

    expected_order = []

    for feature in config["input_features"]:
        settings = config["parameters"][feature]

        if settings["keep_value"]:
            expected_order.append(feature)

        if settings["keep_missing_indicator"]:
            expected_order.append(f"{feature}__missing")

    if expected_order != config["output_features"]:
        raise ValueError("Preprocessor feature order mismatch")

    if (
        len(expected_order) != 75
        or config["output_feature_count"] != 75
    ):
        raise ValueError("Expected exactly 75 output features")

    return config, fingerprint


def graph_from_clean_flows(frame, config):
    """
    Build one complete window from already cleaned flow records.

    Required:
      - All saved numerical input columns
      - Source IP
      - Destination IP

    Labels and binary targets are not required.
    Window assignment must be performed before calling this function.
    """
    if frame.empty:
        raise ValueError("Skip empty windows before building graphs")

    required = [
        *config["input_features"],
        "Source IP",
        "Destination IP",
    ]

    missing = sorted(set(required) - set(frame.columns))

    if missing:
        raise ValueError(f"Missing input columns: {missing}")

    # Explicitly select model inputs only.
    # Label, target_binary, and split are excluded.
    inputs = frame.loc[:, required].copy()

    matrix = transform(inputs, config)

    graph, node_ips = build_inference_graph(
        matrix,
        inputs["Source IP"].to_numpy(dtype=str),
        inputs["Destination IP"].to_numpy(dtype=str),
    )

    return graph, node_ips


def collect_example_flows(metadata, config, edge_count):
    """
    Retrieve the example's original cleaned records using provenance,
    then restore exactly the saved graph's edge order.
    """
    source_files = np.asarray(
        metadata["source_file"], dtype=str
    ).tolist()

    source_records = np.asarray(
        metadata["source_record"], dtype=np.int64
    ).tolist()

    if (
        len(source_files) != edge_count
        or len(source_records) != edge_count
    ):
        raise ValueError("Example provenance length mismatch")

    ordered_keys = list(zip(source_files, source_records))

    if len(set(ordered_keys)) != edge_count:
        raise ValueError("Example contains repeated provenance keys")

    wanted = set(ordered_keys)

    required = list(dict.fromkeys([
        "source_file",
        "source_record",
        "Source IP",
        "Destination IP",
        *config["input_features"],
    ]))

    paths = sorted(CLEAN_DIR.glob("*.csv"))

    if not paths:
        raise FileNotFoundError(
            f"No cleaned CSV files found in {CLEAN_DIR}"
        )

    parts = []

    for index, path in enumerate(paths, start=1):
        print(
            f"Scanning cleaned CSV {index}/{len(paths)}: {path.name}",
            flush=True,
        )

        for chunk in pd.read_csv(
            path,
            usecols=required,
            dtype=str,
            encoding="utf-8",
            keep_default_na=False,
            chunksize=20_000,
        ):
            # Original source_record values must be integer text.
            records = chunk["source_record"].map(int).to_numpy(
                dtype=np.int64
            )

            files = chunk["source_file"].to_numpy(dtype=str)

            mask = np.fromiter(
                (
                    (file_name, int(record)) in wanted
                    for file_name, record in zip(files, records)
                ),
                dtype=bool,
                count=len(chunk),
            )

            if mask.any():
                selected = chunk.loc[mask].copy()
                selected["source_record"] = records[mask]
                parts.append(selected)

    if not parts:
        raise ValueError("No matching example flow records found")

    frame = pd.concat(parts, ignore_index=True)

    found_keys = list(zip(
        frame["source_file"].to_numpy(dtype=str),
        frame["source_record"].to_numpy(dtype=np.int64),
    ))

    counts = Counter(found_keys)

    if any(count != 1 for count in counts.values()):
        raise ValueError("Repeated provenance found in cleaned CSVs")

    if set(found_keys) != wanted:
        missing_count = len(wanted - set(found_keys))
        raise ValueError(
            f"Could not recover all example flows: "
            f"{missing_count} missing"
        )

    positions = {
        key: position
        for position, key in enumerate(found_keys)
    }

    frame = frame.iloc[
        [positions[key] for key in ordered_keys]
    ].reset_index(drop=True)

    if len(frame) != edge_count:
        raise ValueError("Recovered example flow count mismatch")

    return frame


@torch.no_grad()
def main():
    config, preprocessor_hash = load_preprocessor()

    payload = torch.load(
        EXAMPLE_GRAPH,
        map_location="cpu",
        weights_only=True,
    )

    reference = Data.from_dict(payload["graph"])
    metadata = payload["metadata"]

    if metadata["preprocessor_sha256"] != preprocessor_hash:
        raise ValueError(
            "Example graph and preprocessor hashes disagree"
        )

    edge_count = int(reference.edge_index.shape[1])

    print("Recovering cleaned input records...", flush=True)

    frame = collect_example_flows(
        metadata,
        config,
        edge_count,
    )

    print(
        "\nApplying frozen preprocessing and building graph...",
        flush=True,
    )

    graph, node_ips = graph_from_clean_flows(frame, config)

    expected_node_ips = np.asarray(
        metadata["node_ips"],
        dtype=str,
    )

    if not np.array_equal(
        np.asarray(node_ips, dtype=str),
        expected_node_ips,
    ):
        raise ValueError("Node IP ordering differs from saved graph")

    if not torch.equal(
        graph.edge_index,
        reference.edge_index,
    ):
        raise ValueError("Edge ordering differs from saved graph")

    torch.testing.assert_close(
        graph.edge_attr,
        reference.edge_attr,
        rtol=0,
        atol=0,
    )

    torch.testing.assert_close(
        graph.x,
        reference.x,
        rtol=1e-6,
        atol=1e-6,
    )

    print("CSV preprocessing matches saved edge features.")
    print("CSV graph matches saved node features and connectivity.")

    policy = json.loads(POLICY.read_text(encoding="utf-8"))

    if sha256_file(CHECKPOINT) != policy["checkpoint_sha256"]:
        raise ValueError("Checkpoint hash differs from frozen policy")

    if policy["preprocessor_sha256"] != preprocessor_hash:
        raise ValueError(
            "Frozen policy and preprocessing hashes disagree"
        )

    checkpoint = torch.load(
        CHECKPOINT,
        map_location="cpu",
        weights_only=True,
    )

    if checkpoint["epoch"] != policy["checkpoint_epoch"]:
        raise ValueError("Checkpoint epoch differs from frozen policy")

    model_type = checkpoint.get("model_type", "hybrid_gnn")

    if model_type != "hybrid_gnn":
        raise ValueError(f"Unexpected model type: {model_type}")

    threshold = float(policy["threshold"])

    if not np.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Invalid frozen decision threshold")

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

    reference_logits = model(
        reference.x,
        reference.edge_index,
        reference.edge_attr,
    )

    if logits.shape != (edge_count, 2):
        raise ValueError("Unexpected model output shape")

    if not torch.isfinite(logits).all():
        raise ValueError("Nonfinite model output")

    torch.testing.assert_close(
        logits,
        reference_logits,
        rtol=1e-5,
        atol=1e-5,
    )

    scores = (
        torch.softmax(logits, dim=1)[:, 1]
        .to(torch.float64)
        .cpu()
        .numpy()
    )

    flagged = scores >= threshold

    print("\nCSV INFERENCE CHECK COMPLETE")
    print(f"Recovered flows: {len(frame):,}")
    print(f"Nodes: {int(graph.num_nodes):,}")
    print(f"Edge features: {tuple(graph.edge_attr.shape)}")
    print(f"Node features: {tuple(graph.x.shape)}")
    print(f"Model logits: {tuple(logits.shape)}")
    print(f"Frozen threshold: {threshold}")
    print(f"Flagged flows in this example: {int(flagged.sum()):,}")
    print("Model outputs match saved-graph inference.")
    print("Ground-truth labels required: No")
    print("Preprocessing fitted again: No")
    print("Optimizer updates performed: No")
    print("Existing artifacts modified: No")
    print("ALL CSV INFERENCE CHECKS PASSED")


if __name__ == "__main__":
    main()
import json
from collections import Counter
from pathlib import Path

import numpy as np
import torch
from torch_geometric.data import Data


ROOT = Path(__file__).resolve().parents[1]
SHARD_DIR = ROOT / "data/processed/cicids2017/feature_shards"
MANIFEST_PATH = SHARD_DIR / "manifest.json"
OUTPUT_DIR = ROOT / "data/graphs/cicids2017/examples"

REQUIRED_KEYS = [
    "x",
    "y",
    "source_ip",
    "destination_ip",
    "source_file",
    "source_record",
    "label",
    "source_port",
    "destination_port",
    "protocol",
    "window_start",
    "window_end",
    "split",
]


def validate_shard(shard, path, expected_rows):
    absent = set(REQUIRED_KEYS) - set(shard.files)
    if absent:
        raise ValueError(
            f"{path.name}: missing arrays {sorted(absent)}"
        )

    if str(shard["split"].item()) != "train":
        raise ValueError(f"{path.name}: expected a training shard")

    targets = shard["y"]
    windows = shard["window_start"]

    if targets.shape != (expected_rows,):
        raise ValueError(f"{path.name}: incorrect target shape")
    if windows.shape != (expected_rows,):
        raise ValueError(f"{path.name}: incorrect window shape")
    if not np.isin(targets, [0, 1]).all():
        raise ValueError(f"{path.name}: invalid binary targets")


def select_window(training_shards):
    selected = None

    for item in training_shards:
        path = SHARD_DIR / item["file"]
        if not path.is_file():
            raise FileNotFoundError(f"Missing shard: {path}")

        with np.load(path, allow_pickle=False) as shard:
            validate_shard(shard, path, int(item["rows"]))

            attack_mask = shard["y"] == 1
            if not attack_mask.any():
                continue

            # Python min supports timestamp strings.
            # Fixed ISO formatting preserves chronological order.
            timestamps = shard["window_start"][attack_mask].tolist()
            candidate = min(str(value) for value in timestamps)

            if selected is None or candidate < selected:
                selected = candidate

    if selected is None:
        raise ValueError("No training window containing attacks found")

    return selected


def collect_window(training_shards, window):
    keys = [
        key for key in REQUIRED_KEYS
        if key not in {"split", "window_start"}
    ]
    pieces = {key: [] for key in keys}

    for item in training_shards:
        path = SHARD_DIR / item["file"]

        with np.load(path, allow_pickle=False) as shard:
            validate_shard(shard, path, int(item["rows"]))
            selected = shard["window_start"] == window

            if not selected.any():
                continue

            for key in keys:
                array = shard[key]
                if array.shape[0] != int(item["rows"]):
                    raise ValueError(
                        f"{path.name}: row alignment failed for {key}"
                    )
                pieces[key].append(array[selected])

    if not pieces["x"]:
        raise ValueError(f"No flows found for window {window}")

    return {
        key: np.concatenate(arrays, axis=0)
        for key, arrays in pieces.items()
    }


def build_graph(flows):
    edge_features = np.ascontiguousarray(
        flows["x"], dtype=np.float32
    )
    targets = np.ascontiguousarray(flows["y"], dtype=np.int64)

    if edge_features.ndim != 2 or edge_features.shape[1] != 75:
        raise ValueError("Expected edge features with shape [E, 75]")

    edge_count = edge_features.shape[0]
    if edge_count == 0:
        raise ValueError("Cannot construct an empty example graph")
    if targets.shape != (edge_count,):
        raise ValueError("Incorrect edge-target shape")
    if not np.isfinite(edge_features).all():
        raise ValueError("Nonfinite edge features")

    expected_targets = (
        flows["label"].astype(str) != "BENIGN"
    ).astype(np.int64)

    if not np.array_equal(targets, expected_targets):
        raise ValueError("Original labels disagree with binary targets")

    # Sorted IP strings define reproducible local node numbers.
    endpoints = np.concatenate([
        flows["source_ip"].astype(str),
        flows["destination_ip"].astype(str),
    ])
    node_ips, inverse = np.unique(endpoints, return_inverse=True)

    source = np.asarray(inverse[:edge_count], dtype=np.int64)
    destination = np.asarray(inverse[edge_count:], dtype=np.int64)
    node_count = int(len(node_ips))

    outgoing_count = np.bincount(
        source, minlength=node_count
    ).astype(np.float64)
    incoming_count = np.bincount(
        destination, minlength=node_count
    ).astype(np.float64)

    outgoing_sum = np.zeros((node_count, 75), dtype=np.float64)
    incoming_sum = np.zeros((node_count, 75), dtype=np.float64)

    np.add.at(outgoing_sum, source, edge_features)
    np.add.at(incoming_sum, destination, edge_features)

    outgoing_mean = outgoing_sum / np.maximum(
        outgoing_count[:, None], 1.0
    )
    incoming_mean = incoming_sum / np.maximum(
        incoming_count[:, None], 1.0
    )

    node_features = np.ascontiguousarray(
        np.column_stack([
            np.log1p(outgoing_count),
            np.log1p(incoming_count),
            outgoing_mean,
            incoming_mean,
        ]),
        dtype=np.float32,
    )
    edge_index = np.ascontiguousarray(
        np.stack([source, destination]), dtype=np.int64
    )

    graph = Data(
        x=torch.from_numpy(node_features),
        edge_index=torch.from_numpy(edge_index),
        edge_attr=torch.from_numpy(edge_features),
        edge_y=torch.from_numpy(targets),
        num_nodes=node_count,
    )

    graph.validate(raise_on_error=True)

    if tuple(graph.x.shape) != (node_count, 152):
        raise ValueError("Incorrect node-feature shape")
    if tuple(graph.edge_attr.shape) != (edge_count, 75):
        raise ValueError("Incorrect edge-feature shape")
    if tuple(graph.edge_y.shape) != (edge_count,):
        raise ValueError("Incorrect edge-target shape")
    if not torch.isfinite(graph.x).all().item():
        raise ValueError("Nonfinite node features")

    # Confirm that node mapping preserves the original endpoints.
    if not np.array_equal(
        node_ips[source], flows["source_ip"].astype(str)
    ):
        raise ValueError("Source IP mapping failed")
    if not np.array_equal(
        node_ips[destination], flows["destination_ip"].astype(str)
    ):
        raise ValueError("Destination IP mapping failed")

    return graph, node_ips


def main():
    if not MANIFEST_PATH.is_file():
        raise FileNotFoundError(f"Missing manifest: {MANIFEST_PATH}")

    manifest = json.loads(
        MANIFEST_PATH.read_text(encoding="utf-8")
    )
    feature_names = manifest["feature_names"]

    if manifest["feature_count"] != 75 or len(feature_names) != 75:
        raise ValueError("Expected exactly 75 edge features")

    training_shards = [
        item for item in manifest["shards"]
        if item["split"] == "train"
    ]
    if not training_shards:
        raise ValueError("No training shards in manifest")

    if len({item["file"] for item in training_shards}) != len(
        training_shards
    ):
        raise ValueError("Repeated training shard in manifest")

    print("Selecting a training window...", flush=True)
    window = select_window(training_shards)

    print(f"Collecting all flows for {window}...", flush=True)
    flows = collect_window(training_shards, window)

    print("Constructing graph...", flush=True)
    graph, node_ips = build_graph(flows)

    # Python set/sorted avoids NumPy string reductions.
    window_ends = sorted(
        set(str(value) for value in flows["window_end"].tolist())
    )
    if len(window_ends) != 1:
        raise ValueError("Inconsistent window-end metadata")

    window_end = window_ends[0]
    labels = flows["label"].astype(str).tolist()
    label_counts = dict(Counter(labels))

    metadata = {
        "split": "train",
        "window_start": window,
        "window_end": window_end,
        "node_ips": node_ips.tolist(),
        "edge_feature_names": feature_names,
        "node_feature_order": (
            ["log1p_outgoing_count", "log1p_incoming_count"]
            + [f"outgoing_mean::{name}" for name in feature_names]
            + [f"incoming_mean::{name}" for name in feature_names]
        ),
        "source_file": flows["source_file"].astype(str).tolist(),
        "source_record": flows["source_record"].astype(
            np.int64
        ).tolist(),
        "original_labels": labels,
        "source_port": flows["source_port"].astype(np.int64).tolist(),
        "destination_port": flows["destination_port"].astype(
            np.int64
        ).tolist(),
        "protocol": flows["protocol"].astype(np.int64).tolist(),
        "preprocessor_sha256": manifest["preprocessor_sha256"],
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    output = OUTPUT_DIR / "first_training_graph.pt"
    temporary = output.with_suffix(".pt.partial")

    torch.save(
        {"graph": graph.to_dict(), "metadata": metadata},
        temporary,
    )

    restored = torch.load(
        temporary,
        map_location="cpu",
        weights_only=True,
    )
    restored_graph = Data.from_dict(restored["graph"])
    restored_graph.validate(raise_on_error=True)

    for key in ("x", "edge_index", "edge_attr", "edge_y"):
        if not torch.equal(graph[key], restored_graph[key]):
            raise ValueError(f"Save/load verification failed: {key}")

    if restored["metadata"] != metadata:
        raise ValueError("Save/load metadata verification failed")

    temporary.replace(output)

    print(f"\nWindow: {window} -> {window_end}")
    print(f"Nodes: {int(graph.num_nodes):,}")
    print(f"Flow edges: {int(graph.num_edges):,}")
    print(f"Node features: {tuple(graph.x.shape)}")
    print(f"Edge features: {tuple(graph.edge_attr.shape)}")
    print(f"Edge targets: {tuple(graph.edge_y.shape)}")
    print(f"Labels: {label_counts}")
    print("Graph structure and save/load checks passed.")
    print(f"Saved: {output}")


if __name__ == "__main__":
    main()
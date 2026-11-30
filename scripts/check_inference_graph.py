import hashlib
import json
from pathlib import Path

import numpy as np
import torch

from inference_graph import build_inference_graph
from select_model_threshold import MODEL_CLASSES


ROOT = Path(__file__).resolve().parents[1]
GRAPH_PATH = (
    ROOT
    / "data/graphs/cicids2017/examples/first_training_graph.pt"
)
RUN_DIR = (
    ROOT
    / "artifacts/training/hybrid_20261023_170426_614753"
)


def unused_ip(existing, start):
    candidate = start
    while True:
        address = (
            f"198.51.{candidate // 256}.{candidate % 256}"
        )
        if address not in existing:
            return address
        candidate += 1
        if candidate > 65_535:
            raise ValueError("Could not generate an unused test address")


@torch.no_grad()
def main():
    payload = torch.load(
        GRAPH_PATH,
        map_location="cpu",
        weights_only=True,
    )
    stored = payload["graph"]
    metadata = payload["metadata"]

    node_ips = np.asarray(metadata["node_ips"], dtype=str)
    edge_index = stored["edge_index"].cpu().numpy()
    features = stored["edge_attr"].cpu().numpy()

    sources = node_ips[edge_index[0]]
    destinations = node_ips[edge_index[1]]

    # Rebuild using features and endpoints only.
    rebuilt, rebuilt_ips = build_inference_graph(
        features, sources, destinations
    )

    if not np.array_equal(rebuilt_ips, node_ips):
        raise ValueError("Node mapping differs from original graph")

    torch.testing.assert_close(
        rebuilt.x, stored["x"], rtol=1e-6, atol=1e-6
    )
    if not torch.equal(rebuilt.edge_index, stored["edge_index"]):
        raise ValueError("Connectivity differs from original graph")
    if not torch.equal(rebuilt.edge_attr, stored["edge_attr"]):
        raise ValueError("Edge features differ from original graph")

    print("Original graph reconstruction passed.")

    # Add two synthetic, previously unseen hosts.
    existing = set(node_ips.tolist())
    new_source = unused_ip(existing, 1)
    existing.add(new_source)
    new_destination = unused_ip(existing, 2)

    extended_features = np.concatenate([
        features,
        np.zeros((2, 75), dtype=np.float32),
    ])
    extended_sources = np.concatenate([
        sources, [new_source, new_destination]
    ])
    extended_destinations = np.concatenate([
        destinations, [str(node_ips[0]), new_source]
    ])

    extended, extended_ips = build_inference_graph(
        extended_features,
        extended_sources,
        extended_destinations,
    )

    if int(extended.num_nodes) != len(node_ips) + 2:
        raise ValueError("New hosts were not added correctly")
    if int(extended.num_edges) != len(features) + 2:
        raise ValueError("New flows were not added correctly")

    print("Graph construction with new hosts passed.")

    checkpoint_path = RUN_DIR / "best.pt"
    policy = json.loads(
        (RUN_DIR / "decision_threshold.json")
        .read_text(encoding="utf-8")
    )

    checkpoint_hash = hashlib.sha256(
        checkpoint_path.read_bytes()
    ).hexdigest()
    if checkpoint_hash != policy["checkpoint_sha256"]:
        raise ValueError("Checkpoint and threshold policy disagree")
    if (
        metadata["preprocessor_sha256"]
        != policy["preprocessor_sha256"]
    ):
        raise ValueError("Example preprocessing fingerprint mismatch")

    checkpoint = torch.load(
        checkpoint_path,
        map_location="cpu",
        weights_only=True,
    )
    model_type = checkpoint.get(
        "model_type",
        checkpoint["configuration"].get(
            "model_type", "hybrid_gnn"
        ),
    )

    model = MODEL_CLASSES[model_type](
        **checkpoint["model_config"]
    )
    model.load_state_dict(
        checkpoint["model_state_dict"], strict=True
    )
    model.eval()

    # Run checks on CPU to keep this small verification predictable.
    for name, graph in (
        ("original", rebuilt),
        ("extended", extended),
    ):
        logits = model(
            graph.x, graph.edge_index, graph.edge_attr
        )

        if tuple(logits.shape) != (int(graph.num_edges), 2):
            raise ValueError(f"Output shape failed: {name}")
        if not torch.isfinite(logits).all().item():
            raise ValueError(f"Nonfinite output: {name}")

        print(f"{name.capitalize()} graph logits: {tuple(logits.shape)}")

    print(f"\nOriginal nodes: {len(node_ips)}")
    print(f"Extended nodes: {len(extended_ips)}")
    print("Ground-truth labels required: No")
    print("Optimizer updates performed: No")
    print("INFERENCE GRAPH CHECKS PASSED")


if __name__ == "__main__":
    main()
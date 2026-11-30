from ipaddress import ip_address

import numpy as np
import torch
from torch_geometric.data import Data


def build_inference_graph(edge_features, source_ips, destination_ips):
    """
    Build one graph window from transformed flow features.

    Inputs:
        edge_features: [E, 75], already preprocessed
        source_ips: [E]
        destination_ips: [E]

    Returns:
        graph: PyG Data containing x, edge_index, edge_attr
        node_ips: node-number-to-IP mapping

    Ground-truth labels are neither accepted nor required.
    """
    features = np.ascontiguousarray(
        edge_features, dtype=np.float32
    )
    sources = np.asarray(source_ips, dtype=str)
    destinations = np.asarray(destination_ips, dtype=str)

    if features.ndim != 2 or features.shape[1] != 75:
        raise ValueError("Expected transformed features with shape [E, 75]")

    edge_count = features.shape[0]
    if edge_count == 0:
        raise ValueError("Skip empty windows before graph construction")

    if (
        sources.shape != (edge_count,)
        or destinations.shape != (edge_count,)
    ):
        raise ValueError("IP arrays must contain one address per flow")

    if not np.isfinite(features).all():
        raise ValueError("Input features contain NaN or infinity")

    endpoints = np.concatenate([sources, destinations])

    for value in np.unique(endpoints):
        if value != value.strip():
            raise ValueError(f"IP contains surrounding whitespace: {value!r}")
        ip_address(str(value))

    node_ips, inverse = np.unique(
        endpoints, return_inverse=True
    )

    source = np.asarray(
        inverse[:edge_count], dtype=np.int64
    )
    destination = np.asarray(
        inverse[edge_count:], dtype=np.int64
    )
    node_count = int(len(node_ips))

    outgoing_count = np.bincount(
        source, minlength=node_count
    ).astype(np.float64)
    incoming_count = np.bincount(
        destination, minlength=node_count
    ).astype(np.float64)

    outgoing_sum = np.zeros(
        (node_count, 75), dtype=np.float64
    )
    incoming_sum = np.zeros_like(outgoing_sum)

    np.add.at(outgoing_sum, source, features)
    np.add.at(incoming_sum, destination, features)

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
        np.stack([source, destination]),
        dtype=np.int64,
    )

    graph = Data(
        x=torch.from_numpy(node_features),
        edge_index=torch.from_numpy(edge_index),
        edge_attr=torch.from_numpy(features),
        num_nodes=node_count,
    )
    graph.validate(raise_on_error=True)

    if tuple(graph.x.shape) != (node_count, 152):
        raise ValueError("Unexpected node-feature shape")
    if not torch.isfinite(graph.x).all().item():
        raise ValueError("Nonfinite node features")

    if not np.array_equal(node_ips[source], sources):
        raise ValueError("Source mapping failed")
    if not np.array_equal(node_ips[destination], destinations):
        raise ValueError("Destination mapping failed")

    return graph, node_ips
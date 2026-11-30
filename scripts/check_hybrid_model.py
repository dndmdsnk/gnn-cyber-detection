from pathlib import Path

import torch
from torch.nn import functional as F
from torch_geometric.data import Batch, Data

from hybrid_gnn import HybridEdgeGNN


ROOT = Path(__file__).resolve().parents[1]
GRAPH_PATH = (
    ROOT
    / "data/graphs/cicids2017/examples/first_training_graph.pt"
)


def synthetic_graph():
    return Data(
        x=torch.randn(5, 152),
        edge_index=torch.tensor([
            [0, 1, 2, 3, 4, 0],
            [1, 2, 3, 4, 0, 3],
        ], dtype=torch.long),
        edge_attr=torch.randn(6, 75),
        edge_y=torch.tensor([0, 1, 0, 1, 0, 1]),
    )


def main():
    torch.manual_seed(42)
    model = HybridEdgeGNN()

    # 1. Check backward propagation through every model component.
    sample = synthetic_graph()
    model.train()

    logits = model(
        sample.x, sample.edge_index, sample.edge_attr
    )
    if logits.shape != (6, 2):
        raise ValueError("Synthetic output shape is incorrect")

    loss = F.cross_entropy(logits, sample.edge_y)
    if not torch.isfinite(loss).item():
        raise ValueError("Nonfinite synthetic loss")

    loss.backward()

    for name, parameter in model.named_parameters():
        if parameter.grad is None:
            raise ValueError(f"No gradient for {name}")
        if not torch.isfinite(parameter.grad).all().item():
            raise ValueError(f"Nonfinite gradient for {name}")

    model.zero_grad(set_to_none=True)
    print("Gradient check passed.")

    model.eval()
    with torch.no_grad():
        single_logits = model(
            sample.x, sample.edge_index, sample.edge_attr
        )

        # 2. Graph pooling must keep batched graphs separate.
        combined = Batch.from_data_list([sample, sample.clone()])
        combined_logits = model(
            combined.x,
            combined.edge_index,
            combined.edge_attr,
            batch=combined.batch,
        )

        torch.testing.assert_close(
            combined_logits,
            torch.cat([single_logits, single_logits]),
            rtol=1e-4,
            atol=1e-5,
        )
        print("Batch separation check passed.")

        # 3. The same model must accept a different node count.
        larger = Data(
            x=torch.randn(8, 152),
            edge_index=torch.tensor([
                [0, 1, 2, 3, 4, 5, 6, 7],
                [1, 2, 3, 4, 5, 6, 7, 0],
            ], dtype=torch.long),
            edge_attr=torch.randn(8, 75),
        )
        larger_logits = model(
            larger.x, larger.edge_index, larger.edge_attr
        )

        if (
            larger_logits.shape != (8, 2)
            or not torch.isfinite(larger_logits).all().item()
        ):
            raise ValueError("Changing-node-count check failed")

        print("Changing-node-count check passed.")

        # 4. Check the actual graph built from your dataset.
        payload = torch.load(
            GRAPH_PATH,
            map_location="cpu",
            weights_only=True,
        )
        if payload["metadata"]["split"] != "train":
            raise ValueError("Expected a training example")

        graph = Data.from_dict(payload["graph"])
        graph.validate(raise_on_error=True)

        actual_logits = model(
            graph.x, graph.edge_index, graph.edge_attr
        )

        expected_shape = (int(graph.num_edges), 2)
        if tuple(actual_logits.shape) != expected_shape:
            raise ValueError("Actual graph output shape is incorrect")
        if not torch.isfinite(actual_logits).all().item():
            raise ValueError("Nonfinite actual graph logits")

        actual_loss = F.cross_entropy(
            actual_logits, graph.edge_y
        )
        if not torch.isfinite(actual_loss).item():
            raise ValueError("Nonfinite actual graph loss")

    parameters = sum(
        parameter.numel() for parameter in model.parameters()
    )

    print(f"\nModel parameters: {parameters:,}")
    print(f"Actual graph logits: {tuple(actual_logits.shape)}")
    print(f"Untrained diagnostic loss: {actual_loss.item():.6f}")
    print("ALL MODEL CHECKS PASSED")
    print("No optimizer updates or trained checkpoint were created.")


if __name__ == "__main__":
    main()
import torch
from torch import nn
from torch.nn import functional as F

from torch_geometric.nn import (
    GATConv,
    GCNConv,
    SAGEConv,
    global_add_pool,
)
from torch_geometric.utils import softmax


class HybridEdgeGNN(nn.Module):
    def __init__(
        self,
        node_features=152,
        edge_features=75,
        hidden=32,
        dropout=0.2,
    ):
        super().__init__()

        self.node_features = node_features
        self.edge_features = edge_features
        self.dropout = dropout

        self.gcn = nn.ModuleList([
            GCNConv(node_features, hidden, cached=False),
            GCNConv(hidden, hidden, cached=False),
        ])

        self.sage = nn.ModuleList([
            SAGEConv(node_features, hidden, aggr="mean"),
            SAGEConv(hidden, hidden, aggr="mean"),
        ])

        self.gat = nn.ModuleList([
            GATConv(
                node_features,
                hidden,
                heads=2,
                concat=False,
                edge_dim=edge_features,
                fill_value=0.0,
                dropout=dropout,
            ),
            GATConv(
                hidden,
                hidden,
                heads=2,
                concat=False,
                edge_dim=edge_features,
                fill_value=0.0,
                dropout=dropout,
            ),
        ])

        # One learned score for each branch at each node.
        self.branch_score = nn.Linear(hidden, 1, bias=False)
        self.fusion_norm = nn.LayerNorm(hidden)

        # Attention weights over nodes within each graph.
        self.pool_score = nn.Sequential(
            nn.Linear(hidden, hidden),
            nn.Tanh(),
            nn.Linear(hidden, 1, bias=False),
        )

        # Source, destination, difference, product, graph context,
        # and the original transformed edge features.
        classifier_inputs = 5 * hidden + edge_features

        self.edge_classifier = nn.Sequential(
            nn.Linear(classifier_inputs, 64),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(64, 2),
        )

    def encode_branch(self, layers, x, edge_index, edge_attr=None):
        if edge_attr is None:
            h = layers[0](x, edge_index)
        else:
            h = layers[0](x, edge_index, edge_attr=edge_attr)

        h = F.relu(h)
        h = F.dropout(h, p=self.dropout, training=self.training)

        if edge_attr is None:
            h = layers[1](h, edge_index)
        else:
            h = layers[1](h, edge_index, edge_attr=edge_attr)

        return F.relu(h)

    def forward(self, x, edge_index, edge_attr, batch=None):
        if x.ndim != 2 or x.shape[1] != self.node_features:
            raise ValueError("Unexpected node-feature shape")
        if (
            edge_attr.ndim != 2
            or edge_attr.shape[1] != self.edge_features
        ):
            raise ValueError("Unexpected edge-feature shape")
        if edge_index.shape != (2, edge_attr.shape[0]):
            raise ValueError("Connectivity and edge features disagree")

        if batch is None:
            batch = torch.zeros(
                x.shape[0], dtype=torch.long, device=x.device
            )

        gcn_h = self.encode_branch(self.gcn, x, edge_index)
        sage_h = self.encode_branch(self.sage, x, edge_index)
        gat_h = self.encode_branch(
            self.gat, x, edge_index, edge_attr
        )

        branches = torch.stack([gcn_h, sage_h, gat_h], dim=1)
        branch_weights = torch.softmax(
            self.branch_score(branches), dim=1
        )

        fused = (branches * branch_weights).sum(dim=1)
        fused = self.fusion_norm(fused)

        node_scores = self.pool_score(fused).squeeze(-1)
        node_weights = softmax(node_scores, batch)

        graph_context = global_add_pool(
            fused * node_weights.unsqueeze(-1), batch
        )

        source, destination = edge_index
        source_h = fused[source]
        destination_h = fused[destination]

        edge_inputs = torch.cat([
            source_h,
            destination_h,
            torch.abs(source_h - destination_h),
            source_h * destination_h,
            graph_context[batch[source]],
            edge_attr,
        ], dim=-1)

        # Raw logits: CrossEntropyLoss applies its own log-softmax.
        return self.edge_classifier(edge_inputs)
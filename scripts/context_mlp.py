from torch import nn
from torch.nn import functional as F

from hybrid_gnn import HybridEdgeGNN


class ContextMLP(HybridEdgeGNN):
    def __init__(
        self,
        node_features=152,
        edge_features=75,
        hidden=32,
        dropout=0.2,
    ):
        super().__init__(
            node_features=node_features,
            edge_features=edge_features,
            hidden=hidden,
            dropout=dropout,
        )

        # Replace all graph-convolution branches with node-wise
        # linear layers. Fusion, pooling, and the edge head remain.
        self.gcn = self.make_branch(node_features, hidden)
        self.sage = self.make_branch(node_features, hidden)
        self.gat = self.make_branch(node_features, hidden)

    @staticmethod
    def make_branch(node_features, hidden):
        return nn.ModuleList([
            nn.Linear(node_features, hidden),
            nn.Linear(hidden, hidden),
        ])

    def encode_branch(self, layers, x, edge_index, edge_attr=None):
        # Each node is encoded independently.
        # Connectivity and edge attributes are not used here.
        h = F.relu(layers[0](x))
        h = F.dropout(
            h,
            p=self.dropout,
            training=self.training,
        )
        return F.relu(layers[1](h))
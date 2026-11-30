from torch import nn


class EdgeMLP(nn.Module):
    def __init__(
        self,
        edge_features=75,
        hidden=128,
        dropout=0.2,
    ):
        super().__init__()
        self.edge_features = edge_features

        self.classifier = nn.Sequential(
            nn.Linear(edge_features, hidden),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden, 64),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(64, 2),
        )

    def forward(self, x, edge_index, edge_attr, batch=None):
        # The compatible interface lets us reuse the training loop.
        # Predictions depend only on edge_attr.
        if (
            edge_attr.ndim != 2
            or edge_attr.shape[1] != self.edge_features
        ):
            raise ValueError("Unexpected flow-feature shape")

        return self.classifier(edge_attr)
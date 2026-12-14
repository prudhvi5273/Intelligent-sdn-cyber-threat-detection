"""Hybrid CNN-LSTM PyTorch model for multi-class network intrusion detection."""

from __future__ import annotations

import torch
import torch.nn as nn


class HybridCNNLSTM(nn.Module):
    """Hybrid 1D-CNN + LSTM architecture for sequential network flow classification.

    Input shape: (batch_size, seq_len, num_features)
    1. 1D-CNN acts per time step across each flow's feature vector to extract local
       spatial feature interactions.
    2. Multi-layer LSTM processes the resulting sequence of CNN embeddings across
       `seq_len` consecutive flows to capture temporal attack progression.
    3. Classification head outputs multi-class logits for BENIGN and each attack class.
    """

    def __init__(
        self,
        num_features: int,
        num_classes: int,
        cnn_channels: tuple[int, int] = (64, 128),
        lstm_hidden_size: int = 128,
        lstm_num_layers: int = 2,
        dropout: float = 0.3,
    ) -> None:
        super().__init__()
        self.num_features = num_features
        self.num_classes = num_classes

        self.cnn_extractor = nn.Sequential(
            nn.Conv1d(in_channels=1, out_channels=cnn_channels[0], kernel_size=3, padding=1),
            nn.BatchNorm1d(cnn_channels[0]),
            nn.ReLU(inplace=True),
            nn.MaxPool1d(kernel_size=2, stride=2, ceil_mode=True),
            nn.Conv1d(in_channels=cnn_channels[0], out_channels=cnn_channels[1], kernel_size=3, padding=1),
            nn.BatchNorm1d(cnn_channels[1]),
            nn.ReLU(inplace=True),
            nn.AdaptiveAvgPool1d(4),
            nn.Flatten(),
            nn.Dropout(dropout * 0.5),
        )

        cnn_flat_dim = cnn_channels[1] * 4
        self.temporal_proj = nn.Sequential(
            nn.Linear(cnn_flat_dim, 128),
            nn.ReLU(inplace=True),
        )

        self.lstm = nn.LSTM(
            input_size=128,
            hidden_size=lstm_hidden_size,
            num_layers=lstm_num_layers,
            batch_first=True,
            dropout=dropout if lstm_num_layers > 1 else 0.0,
            bidirectional=False,
        )

        self.classifier = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(lstm_hidden_size, 64),
            nn.ReLU(inplace=True),
            nn.Dropout(dropout * 0.5),
            nn.Linear(64, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x: (B, T, F)
        batch_size, seq_len, num_features = x.shape
        x_flat = x.reshape(batch_size * seq_len, 1, num_features)
        cnn_feats = self.cnn_extractor(x_flat)
        step_embeds = self.temporal_proj(cnn_feats).reshape(batch_size, seq_len, -1)

        lstm_out, _ = self.lstm(step_embeds)
        last_hidden = lstm_out[:, -1, :]
        logits = self.classifier(last_hidden)
        return logits

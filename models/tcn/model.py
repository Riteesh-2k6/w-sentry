"""Causal dilated residual TCN (Bai et al. 2018) with static dilations and padding.

No dynamic shapes: left padding is a fixed ConstantPad1d per layer, dilation 2**i per
block, so the graph is identical for every input and quantisation-friendly
(Mazinani 2026 found INT8 of a TCN with dynamic padding failed).
Input (B, N, F) window of N flows; optional device id embedding is concatenated to the
last-step representation before the head (device conditioning, overview.md section 5).
"""
import torch
from torch import nn


class TemporalBlock(nn.Module):
    def __init__(self, c_in, c_out, k, dilation, dropout):
        super().__init__()
        pad = (k - 1) * dilation
        self.pad = nn.ConstantPad1d((pad, 0), 0.0)  # causal: pad left only, static
        self.conv1 = nn.Conv1d(c_in, c_out, k, dilation=dilation)
        self.conv2 = nn.Conv1d(c_out, c_out, k, dilation=dilation)
        self.drop = nn.Dropout(dropout)
        self.down = nn.Conv1d(c_in, c_out, 1) if c_in != c_out else nn.Identity()
        self.act = nn.ReLU()

    def forward(self, x):
        h = self.drop(self.act(self.conv1(self.pad(x))))
        h = self.drop(self.act(self.conv2(self.pad(h))))
        return self.act(h + self.down(x))


class TCN(nn.Module):
    def __init__(self, n_features, channels=(32, 32, 32), kernel_size=3, dropout=0.1, n_out=1,
                 n_devices=0, device_dim=0):
        super().__init__()
        self.dilations = [2 ** i for i in range(len(channels))]
        layers, c_in = [], n_features
        for c, d in zip(channels, self.dilations):
            layers.append(TemporalBlock(c_in, c, kernel_size, d, dropout))
            c_in = c
        self.net = nn.Sequential(*layers)
        self.kernel_size = kernel_size
        self.device_emb = nn.Embedding(n_devices + 1, device_dim) if device_dim > 0 else None  # index 0 = unseen
        self.head = nn.Linear(c_in + (device_dim if device_dim > 0 else 0), n_out)

    def receptive_field(self):
        return 1 + sum(2 * (self.kernel_size - 1) * d for d in self.dilations)

    def forward(self, x, device_idx=None):
        h = self.net(x.transpose(1, 2))[:, :, -1]  # (B, C) at the last (most recent) step
        if self.device_emb is not None:
            h = torch.cat([h, self.device_emb(device_idx)], dim=1)
        return self.head(h)

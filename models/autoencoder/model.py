"""Denoising autoencoder over a flattened window (N flows x F features).

Trained on benign windows only; the score is the mean squared reconstruction error of
the clean input from its corrupted copy. Per-feature error is kept so a detection can
say which features were off. Threshold = quantile of benign validation scores.
"""
import torch
from torch import nn


class DAE(nn.Module):
    def __init__(self, n_in, hidden=(64, 16), dropout=0.0):
        super().__init__()
        enc, d = [], n_in
        for h in hidden:
            enc += [nn.Linear(d, h), nn.ReLU(), nn.Dropout(dropout)]
            d = h
        dec = []
        for h in list(hidden[:-1])[::-1]:
            dec += [nn.Linear(d, h), nn.ReLU()]
            d = h
        dec.append(nn.Linear(d, n_in))
        self.encoder, self.decoder = nn.Sequential(*enc), nn.Sequential(*dec)

    def forward(self, x):
        return self.decoder(self.encoder(x))

    @staticmethod
    def corrupt(x, noise_std, mask_prob, generator=None):
        noisy = x + noise_std * torch.randn(x.shape, generator=generator)
        if mask_prob > 0:
            noisy = noisy * (torch.rand(x.shape, generator=generator) >= mask_prob)
        return noisy

    def per_feature_error(self, x, n_flows):
        """(B, F) mean squared error per schema feature, averaged over the window positions."""
        with torch.no_grad():
            err = (self(x) - x) ** 2
        return err.view(len(x), n_flows, -1).mean(1)

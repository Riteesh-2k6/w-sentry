"""Predict the next 2 s of a device's normal traffic; what lies above the prediction is the deviation. Rules: experiments/configs/an1_rules.md.

Two optional looks beyond the last 8 units: `mem` attends to the device's own first 300 s, which stay fixed, so that a slow increase cannot
shift the standard; `all` attends to what the other devices did during the same 8 units.
"""
import math

import torch
from torch import nn

from models.tcn.model import TemporalBlock

HIST, STATES, WIDTH, MIN_SPREAD, MIN_SHARE = 8, 3, 32, 0.3, 0.05   # MIN_SPREAD in log units, as the profile's


class Look(nn.Module):
    """Attention of the current state over a set of tokens. A set without any token adds nothing."""

    def __init__(self, n_in):
        super().__init__()
        self.token, self.att, self.norm = nn.Sequential(nn.Linear(n_in, WIDTH), nn.ReLU()), nn.MultiheadAttention(WIDTH, 2, batch_first=True), nn.LayerNorm(WIDTH)

    def forward(self, h, tokens, hidden):
        empty = hidden.all(1)
        hidden = hidden & ~empty[:, None]
        t = self.token(tokens)
        out, _ = self.att(h[:, None], t, t, key_padding_mask=hidden, need_weights=False)
        return self.norm(h + out[:, 0] * (~empty)[:, None])


class Net(nn.Module):
    def __init__(self, n, scale, mem=False, all_=False):
        """n: features. scale: their (mean, spread) in the training data; inputs are log1p counts."""
        super().__init__()
        self.register_buffer("mean", scale[0]); self.register_buffer("std", scale[1])
        self.tcn = nn.Sequential(TemporalBlock(n, WIDTH, 3, 1, 0.0), TemporalBlock(WIDTH, WIDTH, 3, 2, 0.0))
        self.mem, self.all = Look(n) if mem else None, Look(2 * n) if all_ else None
        self.head = nn.Sequential(nn.Linear(WIDTH, 2 * WIDTH), nn.ReLU(), nn.Linear(2 * WIDTH, STATES * (2 * n + 1)))
        self.n = n

    def z(self, x):
        return (x - self.mean) / self.std

    def forward(self, hist, mem=None, mem_hidden=None, others=None, others_hidden=None):
        """hist (B, 8, F); mem (B, M, F); others (B, D, 8, F). -> share (B, S), value and variation (B, S, F), in log units."""
        h = self.tcn(self.z(hist).transpose(1, 2))[:, :, -1]
        if self.mem:
            h = self.mem(h, self.z(mem), mem_hidden)
        if self.all:
            o = self.z(others)
            h = self.all(h, torch.cat([o.mean(2), o[:, :, -1]], -1), others_hidden)
        share, value, spread = self.head(h).split([STATES, STATES * self.n, STATES * self.n], 1)
        shape = (-1, STATES, self.n)
        return share.softmax(1), value.view(shape) * self.std + self.mean, nn.functional.softplus(spread).view(shape) * self.std + MIN_SPREAD


def surprise(out, y):
    """Negative log likelihood per sample."""
    share, value, spread = out
    lp = (-0.5 * ((y[:, None] - value) / spread) ** 2 - spread.log() - 0.5 * math.log(2 * math.pi)).sum(2)
    return -torch.logsumexp(share.clamp_min(1e-8).log() + lp, 1)


def deviation(share, value, spread, y, both=False):
    """(B, F): how far each feature lies above the nearest normal state, in units of its variation. both: above or below."""
    d = (y[:, None] - value) / spread
    far = d.abs().amax(2).masked_fill(share < MIN_SHARE, float("inf"))  # nearest in both directions: else all below the busiest state is normal
    d = d[torch.arange(len(d)), far.argmin(1)]
    return d.abs() if both else d.clamp_min(0)


def raise_history(hist, gen):
    """A slow increase before a normal unit: in half of the samples some features grow over the 8 units by up to 2 log units."""
    b, h, f = hist.shape
    use = (torch.rand(b, 1, 1, generator=gen) < 0.5) & (torch.rand(b, 1, f, generator=gen) < 0.5)
    return hist + use * 2 * torch.rand(b, 1, f, generator=gen) * torch.linspace(1 / h, 1, h)[None, :, None]

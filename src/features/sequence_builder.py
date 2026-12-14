"""Meaningful temporal sequence construction for Hybrid CNN-LSTM flow classification.

Design rationale:
- Individual network flows do not constitute a multi-step time series by arbitrarily reshaping
  one feature vector of length F into (seq_len, F/seq_len).
- Instead, we construct genuine temporal sequences of consecutive network flows:
    (batch, seq_len, num_features)
  where each step t in 1..seq_len is a complete flow feature vector from consecutive traffic.
- During offline training/evaluation on CICIDS2017 (where flows in each split may come from
  distinct capture sessions), flows within each class/session are grouped into contiguous
  non-overlapping windows of `seq_len` consecutive flows so the LSTM models inter-flow
  temporal progression (e.g., burst rate evolution, packet-length periodicity, IAT cadence).
- During live SDN inference, `LiveSequenceBuffer` maintains per-source-IP (or per-flow-pair)
  rolling deques of the latest `seq_len` observed flows (left-padded with the earliest flow
  only until `seq_len` consecutive flows arrive, so real-time alerts still fire immediately
  while converging to full multi-flow temporal context).
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Deque, Dict, Tuple

import numpy as np

from src.config import RANDOM_STATE, SEQUENCE_LENGTH


def build_flow_sequences(
    X: np.ndarray,
    y: np.ndarray,
    seq_len: int = SEQUENCE_LENGTH,
    stride: int | None = None,
    shuffle: bool = False,
    random_state: int = RANDOM_STATE,
) -> Tuple[np.ndarray, np.ndarray]:
    """Construct genuine multi-flow temporal sequences (N, seq_len, F) grouped by contiguous flow windows.

    Grouping by class before sliding ensures each training/evaluation sequence window represents
    a coherent multi-flow session burst of that traffic category rather than mixing unrelated flows.
    """
    if seq_len < 1:
        raise ValueError("seq_len must be >= 1")
    step = stride if stride is not None else seq_len

    X_seqs = []
    y_seqs = []

    unique_classes = np.unique(y)
    for cls_id in unique_classes:
        cls_idx = np.where(y == cls_id)[0]
        X_cls = X[cls_idx]
        n_cls = len(X_cls)

        if n_cls < seq_len:
            # Repeat-pad only when a rare class split has fewer than seq_len samples
            pad_needed = seq_len - n_cls
            padded = np.vstack([X_cls, np.repeat(X_cls[-1:], pad_needed, axis=0)])
            X_seqs.append(padded)
            y_seqs.append(cls_id)
            continue

        for start in range(0, n_cls - seq_len + 1, step):
            X_seqs.append(X_cls[start : start + seq_len])
            y_seqs.append(cls_id)

    X_arr = np.asarray(X_seqs, dtype=np.float32)
    y_arr = np.asarray(y_seqs, dtype=np.int64)

    if shuffle and len(y_arr) > 1:
        rng = np.random.default_rng(random_state)
        perm = rng.permutation(len(y_arr))
        X_arr = X_arr[perm]
        y_arr = y_arr[perm]

    return X_arr, y_arr


class LiveSequenceBuffer:
    """Rolling per-endpoint-pair flow buffer that builds (1, seq_len, F) temporal windows online."""

    def __init__(self, seq_len: int = SEQUENCE_LENGTH) -> None:
        self.seq_len = seq_len
        self._buffers: Dict[Tuple[str, str], Deque[np.ndarray]] = defaultdict(
            lambda: deque(maxlen=self.seq_len)
        )

    def push_and_build(self, src_ip: str, dst_ip: str, flow_vector: np.ndarray) -> np.ndarray:
        """Append the latest preprocessed flow vector for (src_ip, dst_ip) and return (seq_len, F)."""
        vec = np.asarray(flow_vector, dtype=np.float32).reshape(-1)
        buf = self._buffers[(src_ip, dst_ip)]
        buf.append(vec)
        items = list(buf)
        if len(items) < self.seq_len:
            # Repeat earliest observed flow until buffer warms up to seq_len flows
            pad_count = self.seq_len - len(items)
            items = [items[0]] * pad_count + items
        return np.stack(items, axis=0).astype(np.float32)

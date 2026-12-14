"""SMOTE-based class balancing applied strictly to training data with 16 GB RAM safeguards."""

from __future__ import annotations

import json
from collections import Counter
from typing import Dict, Tuple

import numpy as np
from imblearn.over_sampling import SMOTE
from sklearn.preprocessing import LabelEncoder

from src.config import PLOTS_DIR, RANDOM_STATE, REPORTS_DIR, SMOTE_MAX_SAMPLES_PER_CLASS
from src.utils.logger import get_logger

logger = get_logger("features.smote")


def balance_training_data_with_smote(
    X_train: np.ndarray,
    y_train: np.ndarray,
    label_encoder: LabelEncoder,
    max_samples_per_class: int = SMOTE_MAX_SAMPLES_PER_CLASS,
    random_state: int = RANDOM_STATE,
    save_report_and_plot: bool = True,
) -> Tuple[np.ndarray, np.ndarray, Dict]:
    """Apply SMOTE ONLY to training data; cap majority classes if needed for 16 GB RAM stability.

    For classes larger than `max_samples_per_class`, deterministic stratified subsampling is performed
    before SMOTE oversamples minority classes up to `target_count`, keeping memory bounded while
    preserving multi-class balance.
    """
    before_counts_raw = Counter(y_train.tolist())
    before_named = {
        str(label_encoder.inverse_transform([cls_id])[0]): int(cnt)
        for cls_id, cnt in sorted(before_counts_raw.items())
    }

    rng = np.random.default_rng(random_state)
    kept_indices = []
    for cls_id, cnt in before_counts_raw.items():
        cls_indices = np.where(y_train == cls_id)[0]
        if cnt > max_samples_per_class:
            chosen = rng.choice(cls_indices, size=max_samples_per_class, replace=False)
            kept_indices.append(chosen)
        else:
            kept_indices.append(cls_indices)

    kept_idx = np.concatenate(kept_indices)
    rng.shuffle(kept_idx)
    X_work = X_train[kept_idx].astype(np.float32)
    y_work = y_train[kept_idx]

    work_counts = Counter(y_work.tolist())
    min_class_count = min(work_counts.values())
    if min_class_count < 2:
        raise ValueError(f"SMOTE requires at least 2 samples per class; found minimum={min_class_count}")

    k_neighbors = min(5, min_class_count - 1)
    # Oversample minority classes up to median/cap (avoid blowing up ultra-huge BENIGN)
    target_per_class = min(max(work_counts.values()), max_samples_per_class)
    sampling_strategy = {
        cls_id: target_per_class
        for cls_id, cnt in work_counts.items()
        if cnt < target_per_class
    }

    if sampling_strategy:
        smote = SMOTE(
            sampling_strategy=sampling_strategy,
            k_neighbors=k_neighbors,
            random_state=random_state,
        )
        X_balanced, y_balanced = smote.fit_resample(X_work, y_work)
    else:
        X_balanced, y_balanced = X_work, y_work

    X_balanced = X_balanced.astype(np.float32)
    after_counts_raw = Counter(y_balanced.tolist())
    after_named = {
        str(label_encoder.inverse_transform([cls_id])[0]): int(cnt)
        for cls_id, cnt in sorted(after_counts_raw.items())
    }

    report = {
        "applied_only_to_training_split": True,
        "max_samples_per_class_cap": int(max_samples_per_class),
        "smote_k_neighbors": int(k_neighbors),
        "total_before": int(len(y_train)),
        "total_after": int(len(y_balanced)),
        "distribution_before": before_named,
        "distribution_after": after_named,
    }

    if save_report_and_plot:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        (REPORTS_DIR / "smote_class_balance.json").write_text(
            json.dumps(report, indent=2),
            encoding="utf-8",
        )
        _save_distribution_plot(before_named, after_named)

    logger.info("SMOTE balancing complete -> Train before: %d, after: %d", len(y_train), len(y_balanced))
    return X_balanced, y_balanced, report


def _save_distribution_plot(before_named: Dict[str, int], after_named: Dict[str, int]) -> None:
    """Save bar chart comparing training class counts before and after SMOTE."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    classes = list(before_named.keys())
    before_vals = [before_named[c] for c in classes]
    after_vals = [after_named.get(c, 0) for c in classes]

    x = np.arange(len(classes))
    width = 0.38

    fig, ax = plt.subplots(figsize=(12, 6))
    ax.bar(x - width / 2, before_vals, width, label="Before SMOTE (Train)")
    ax.bar(x + width / 2, after_vals, width, label="After SMOTE (Train)")
    ax.set_yscale("log")
    ax.set_xticks(x)
    ax.set_xticklabels(classes, rotation=35, ha="right", fontsize=8)
    ax.set_ylabel("Sample Count (log scale)")
    ax.set_title("Training Set Class Distribution Before and After SMOTE")
    ax.legend()
    plt.tight_layout()

    PLOTS_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(PLOTS_DIR / "smote_class_distribution.png", dpi=150)
    plt.close(fig)

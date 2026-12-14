"""Feature selection module fitted exclusively on training data to prevent data leakage."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import mutual_info_classif
from sklearn.model_selection import StratifiedShuffleSplit

from src.config import PRIORITY_TRAFFIC_FEATURES, RANDOM_STATE, REPORTS_DIR, TOP_K_FEATURES
from src.utils.logger import get_logger

logger = get_logger("features.selection")


def select_important_features(
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    top_k: int = TOP_K_FEATURES,
    sample_size_for_ranking: int = 120_000,
    random_state: int = RANDOM_STATE,
    save_report: bool = True,
) -> Tuple[List[str], Dict]:
    """Rank features on training split using Random Forest + Mutual Information and select top_k features.

    Returns the exact ordered list of selected feature names and the ranking metadata dictionary.
    """
    n_rows = len(X_train)
    if n_rows > sample_size_for_ranking:
        splitter = StratifiedShuffleSplit(
            n_splits=1,
            train_size=sample_size_for_ranking,
            random_state=random_state,
        )
        idx, _ = next(splitter.split(X_train, y_train))
        X_sub = X_train.iloc[idx]
        y_sub = y_train[idx]
    else:
        X_sub = X_train
        y_sub = y_train

    feature_names = list(X_train.columns)
    logger.info("Computing Random Forest + Mutual Information scores on %d training rows (%d features)...", len(X_sub), len(feature_names))

    rf = RandomForestClassifier(
        n_estimators=80,
        max_depth=16,
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=random_state,
    )
    rf.fit(X_sub, y_sub)
    rf_scores = rf.feature_importances_

    mi_scores = mutual_info_classif(
        X_sub.fillna(0.0).to_numpy(dtype=np.float32),
        y_sub,
        random_state=random_state,
    )

    rf_norm = rf_scores / (rf_scores.max() + 1e-12)
    mi_norm = mi_scores / (mi_scores.max() + 1e-12)
    combined_scores = 0.6 * rf_norm + 0.4 * mi_norm

    ranking = []
    for name, rf_s, mi_s, comb_s in zip(feature_names, rf_scores, mi_scores, combined_scores):
        ranking.append(
            {
                "feature": name,
                "rf_importance": float(rf_s),
                "mutual_info": float(mi_s),
                "combined_score": float(comb_s),
                "is_core_traffic_feature": name in PRIORITY_TRAFFIC_FEATURES,
            }
        )

    ranking.sort(key=lambda item: item["combined_score"], reverse=True)
    effective_k = min(top_k, len(ranking))
    selected = [item["feature"] for item in ranking[:effective_k]]

    # Guarantee key traffic-flow descriptors are retained if present in dataset and close in rank
    for core_feat in PRIORITY_TRAFFIC_FEATURES[:5]:
        if core_feat in feature_names and core_feat not in selected:
            # Replace the lowest-scoring non-core feature at the tail
            for idx_rev in range(len(selected) - 1, -1, -1):
                if selected[idx_rev] not in PRIORITY_TRAFFIC_FEATURES:
                    selected[idx_rev] = core_feat
                    break

    report = {
        "selection_method": "0.6 * RandomForestImportance + 0.4 * MutualInformation (fit on train split only)",
        "ranking_sample_size": int(len(X_sub)),
        "total_candidate_features": len(feature_names),
        "num_selected_features": len(selected),
        "selected_features": selected,
        "top_ranked_details": ranking[:effective_k],
    }

    if save_report:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        out_path = REPORTS_DIR / "feature_selection_report.json"
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        logger.info("Saved feature selection report to %s", out_path)

    return selected, report

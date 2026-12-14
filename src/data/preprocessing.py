"""Leak-free splitting, label encoding, scaling, and preprocessing configuration persistence."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

from src.config import (
    ARTIFACTS_DIR,
    LABEL_ENCODER_PATH,
    PREPROCESSING_CONFIG_PATH,
    RANDOM_STATE,
    SCALER_PATH,
    TEST_RATIO,
    TRAIN_RATIO,
    VAL_RATIO,
)
from src.utils.logger import get_logger

logger = get_logger("data.preprocessing")


@dataclass
class SplitData:
    X_train: pd.DataFrame
    X_val: pd.DataFrame
    X_test: pd.DataFrame
    y_train: np.ndarray
    y_val: np.ndarray
    y_test: np.ndarray
    label_encoder: LabelEncoder
    feature_names: List[str]


def split_features_and_target(
    df: pd.DataFrame,
    min_samples_per_class: int = 10,
) -> Tuple[pd.DataFrame, pd.Series]:
    """Separate numeric features and multi-class target labels.

    Filters out classes with fewer than `min_samples_per_class` only if stratification
    would otherwise be impossible (documented in preprocessing_config.json).
    """
    counts = df["Label"].value_counts()
    rare_classes = counts[counts < min_samples_per_class].index.tolist()
    if rare_classes:
        logger.warning(
            "Dropping ultra-rare classes with <%d samples so stratified 3-way split + SMOTE remain valid: %s",
            min_samples_per_class,
            rare_classes,
        )
        df = df[~df["Label"].isin(rare_classes)].reset_index(drop=True)

    feature_cols = [c for c in df.columns if c != "Label"]
    X = df[feature_cols].astype(np.float32)
    y = df["Label"].astype(str)
    return X, y


def stratified_split_no_leakage(
    df: pd.DataFrame,
    train_ratio: float = TRAIN_RATIO,
    val_ratio: float = VAL_RATIO,
    test_ratio: float = TEST_RATIO,
    random_state: int = RANDOM_STATE,
) -> SplitData:
    """Split dataset into train/val/test BEFORE feature selection, scaling, or SMOTE to prevent leakage."""
    if not np.isclose(train_ratio + val_ratio + test_ratio, 1.0):
        raise ValueError("train_ratio + val_ratio + test_ratio must equal 1.0")

    X, y_str = split_features_and_target(df)
    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_str)

    X_train, X_temp, y_train, y_temp = train_test_split(
        X,
        y,
        test_size=(1.0 - train_ratio),
        stratify=y,
        random_state=random_state,
    )

    val_fraction_of_temp = val_ratio / (val_ratio + test_ratio)
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp,
        y_temp,
        test_size=(1.0 - val_fraction_of_temp),
        stratify=y_temp,
        random_state=random_state,
    )

    logger.info(
        "Stratified split complete -> Train: %d, Val: %d, Test: %d, Classes: %d",
        len(X_train),
        len(X_val),
        len(X_test),
        len(label_encoder.classes_),
    )

    return SplitData(
        X_train=X_train.reset_index(drop=True),
        X_val=X_val.reset_index(drop=True),
        X_test=X_test.reset_index(drop=True),
        y_train=y_train,
        y_val=y_val,
        y_test=y_test,
        label_encoder=label_encoder,
        feature_names=list(X.columns),
    )


def fit_and_apply_scaler(
    X_train: np.ndarray,
    X_val: np.ndarray,
    X_test: np.ndarray,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, StandardScaler]:
    """Fit StandardScaler ONLY on training features, then transform train, val, and test."""
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train).astype(np.float32)
    X_val_scaled = scaler.transform(X_val).astype(np.float32)
    X_test_scaled = scaler.transform(X_test).astype(np.float32)
    return X_train_scaled, X_val_scaled, X_test_scaled, scaler


def save_preprocessing_artifacts(
    scaler: StandardScaler,
    label_encoder: LabelEncoder,
    selected_features: List[str],
    config_metadata: Dict,
    artifacts_dir: Path = ARTIFACTS_DIR,
) -> None:
    """Persist fitted scaler, label encoder, exact selected feature list, and config metadata."""
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(scaler, artifacts_dir / SCALER_PATH.name)
    joblib.dump(label_encoder, artifacts_dir / LABEL_ENCODER_PATH.name)

    features_payload = {
        "selected_features": selected_features,
        "num_features": len(selected_features),
        "classes": list(label_encoder.classes_),
    }
    (artifacts_dir / "selected_features.json").write_text(
        json.dumps(features_payload, indent=2),
        encoding="utf-8",
    )
    (artifacts_dir / PREPROCESSING_CONFIG_PATH.name).write_text(
        json.dumps(config_metadata, indent=2),
        encoding="utf-8",
    )
    logger.info("Saved scaler, label encoder, selected_features.json, and preprocessing_config.json to %s", artifacts_dir)

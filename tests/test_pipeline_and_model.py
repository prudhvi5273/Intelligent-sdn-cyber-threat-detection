"""Unit and integration tests for CICIDS2017 preprocessing, SMOTE, feature selection, and HybridCNNLSTM."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.data.dataset import load_and_clean_cicids2017
from src.data.preprocessing import (
    fit_and_apply_scaler,
    save_preprocessing_artifacts,
    stratified_split_no_leakage,
)
from src.features.feature_selection import select_important_features
from src.features.sequence_builder import LiveSequenceBuffer, build_flow_sequences
from src.features.smote_balancer import balance_training_data_with_smote
from src.models.evaluator import evaluate_model
from src.models.trainer import train_cnn_lstm


def _make_synthetic_cicids_csv(tmp_dir: Path) -> Path:
    rng = np.random.default_rng(7)
    rows = []
    class_specs = [
        ("BENIGN", 80, 1.0),
        ("DDoS", 30, 6.0),
        ("PortScan", 25, 12.0),
        ("Web Attack - Brute Force", 15, 20.0),
    ]
    for label, count, shift in class_specs:
        for _ in range(count):
            rows.append(
                {
                    " Destination Port": 80 if label != "PortScan" else int(rng.integers(1, 1024)),
                    " Flow Duration": float(abs(rng.normal(1000 * shift, 100))),
                    " Total Fwd Packets": float(max(1, int(rng.normal(5 * shift, 2)))),
                    " Total Backward Packets": float(max(0, int(rng.normal(3 * shift, 1)))),
                    " Flow Bytes/s": float(abs(rng.normal(500 * shift, 50))),
                    " Flow Packets/s": float(abs(rng.normal(20 * shift, 5))),
                    " Packet Length Mean": float(abs(rng.normal(60 + shift * 5, 10))),
                    " Packet Length Std": float(abs(rng.normal(15 + shift, 3))),
                    " Flow IAT Mean": float(abs(rng.normal(200 * shift, 20))),
                    " Flow IAT Std": float(abs(rng.normal(50 * shift, 10))),
                    " SYN Flag Count": float(1 if label in ("DDoS", "PortScan") else 0),
                    " ACK Flag Count": float(1 if label == "BENIGN" else 0),
                    " Label": label,
                }
            )
    # Inject dirty rows (Infinity, NaN, duplicate) to verify cleaning
    dirty_inf = dict(rows[0])
    dirty_inf[" Flow Bytes/s"] = "Infinity"
    dirty_nan = dict(rows[1])
    dirty_nan[" Flow IAT Mean"] = np.nan
    dup_row = dict(rows[0])
    rows.extend([dirty_inf, dirty_nan, dup_row])

    df = pd.DataFrame(rows)
    csv_path = tmp_dir / "Sample-CICIDS.pcap_ISCX.csv"
    df.to_csv(csv_path, index=False)
    return csv_path


def test_full_ml_pipeline_end_to_end(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    _make_synthetic_cicids_csv(raw_dir)

    df, report = load_and_clean_cicids2017(raw_dir=raw_dir, save_inspection_report=False)
    assert report["num_classes"] == 4
    assert "BENIGN" in report["class_distribution"]
    assert "Web Attack - Brute Force" in report["class_distribution"]
    assert df.isna().sum().sum() == 0

    split = stratified_split_no_leakage(df)
    assert len(split.label_encoder.classes_) == 4

    selected, _ = select_important_features(
        split.X_train, split.y_train, top_k=8, save_report=False
    )
    assert len(selected) == 8

    X_tr, X_val, X_te, scaler = fit_and_apply_scaler(
        split.X_train[selected].to_numpy(dtype=np.float32),
        split.X_val[selected].to_numpy(dtype=np.float32),
        split.X_test[selected].to_numpy(dtype=np.float32),
    )

    X_tr_bal, y_tr_bal, smote_rep = balance_training_data_with_smote(
        X_tr, split.y_train, split.label_encoder, max_samples_per_class=60, save_report_and_plot=False
    )
    assert smote_rep["applied_only_to_training_split"] is True
    # Validation & test counts must remain untouched by SMOTE
    assert len(X_val) == len(split.y_val)
    assert len(X_te) == len(split.y_test)
    assert len(y_tr_bal) >= len(split.y_train)

    X_tr_seq, y_tr_seq = build_flow_sequences(X_tr_bal, y_tr_bal, seq_len=4, shuffle=True)
    X_val_seq, y_val_seq = build_flow_sequences(X_val, split.y_val, seq_len=4)
    X_te_seq, y_te_seq = build_flow_sequences(X_te, split.y_test, seq_len=4)
    assert X_tr_seq.ndim == 3 and X_tr_seq.shape[1:] == (4, 8)

    artifacts = tmp_path / "artifacts"
    save_preprocessing_artifacts(
        scaler=scaler,
        label_encoder=split.label_encoder,
        selected_features=selected,
        config_metadata={"sequence_length": 4},
        artifacts_dir=artifacts,
    )
    assert (artifacts / "selected_features.json").exists()

    model, train_info = train_cnn_lstm(
        X_tr_seq,
        y_tr_seq,
        X_val_seq,
        y_val_seq,
        class_names=list(split.label_encoder.classes_),
        selected_features=selected,
        epochs=3,
        batch_size=16,
        model_save_path=artifacts / "cnn_lstm_model.pt",
    )
    assert (artifacts / "cnn_lstm_model.pt").exists()

    eval_res = evaluate_model(
        model,
        X_te_seq,
        y_te_seq,
        class_names=list(split.label_encoder.classes_),
        training_info=train_info,
        report_path=tmp_path / "eval.json",
        plots_dir=tmp_path / "plots",
    )
    assert 0.0 <= eval_res["overall_metrics"]["accuracy"] <= 1.0
    assert (tmp_path / "plots" / "training_validation_accuracy.png").exists()
    assert (tmp_path / "plots" / "training_validation_loss.png").exists()
    assert (tmp_path / "plots" / "confusion_matrix.png").exists()


def test_live_sequence_buffer_rolling_window() -> None:
    buf = LiveSequenceBuffer(seq_len=5)
    seq1 = buf.push_and_build("10.0.0.1", "10.0.0.100", np.ones(4, dtype=np.float32))
    assert seq1.shape == (5, 4)
    seq2 = buf.push_and_build("10.0.0.1", "10.0.0.100", np.full(4, 2.0, dtype=np.float32))
    assert np.allclose(seq2[-1], 2.0)
    assert np.allclose(seq2[0], 1.0)

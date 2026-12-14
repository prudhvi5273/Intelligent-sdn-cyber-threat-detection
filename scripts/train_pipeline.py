"""End-to-end offline training & evaluation pipeline for CICIDS2017 Hybrid CNN-LSTM."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Allow direct script execution
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.config import (
    ARTIFACTS_DIR,
    RANDOM_STATE,
    RAW_DATA_DIR,
    SEQUENCE_LENGTH,
    SMOTE_MAX_SAMPLES_PER_CLASS,
    TOP_K_FEATURES,
)
from src.data.dataset import load_and_clean_cicids2017, print_acquisition_instructions
from src.data.preprocessing import (
    fit_and_apply_scaler,
    save_preprocessing_artifacts,
    stratified_split_no_leakage,
)
from src.features.feature_selection import select_important_features
from src.features.sequence_builder import build_flow_sequences
from src.features.smote_balancer import balance_training_data_with_smote
from src.models.evaluator import evaluate_model
from src.models.trainer import train_cnn_lstm
from src.utils.logger import get_logger

logger = get_logger("scripts.train_pipeline")


def run_training_pipeline(
    raw_dir: Path = RAW_DATA_DIR,
    top_k: int = TOP_K_FEATURES,
    seq_len: int = SEQUENCE_LENGTH,
    smote_cap: int = SMOTE_MAX_SAMPLES_PER_CLASS,
    epochs: int = 25,
    batch_size: int = 256,
    max_rows_per_file: int | None = None,
) -> dict:
    """Execute full leak-free CICIDS2017 training and evaluation workflow."""
    try:
        df, dataset_report = load_and_clean_cicids2017(
            raw_dir=raw_dir,
            max_rows_per_file=max_rows_per_file,
            save_inspection_report=True,
        )
    except FileNotFoundError as exc:
        logger.error(str(exc))
        print(print_acquisition_instructions(raw_dir))
        raise

    split = stratified_split_no_leakage(df, random_state=RANDOM_STATE)

    selected_features, fs_report = select_important_features(
        split.X_train,
        split.y_train,
        top_k=top_k,
        random_state=RANDOM_STATE,
        save_report=True,
    )

    X_train_sel = split.X_train[selected_features].to_numpy(dtype="float32")
    X_val_sel = split.X_val[selected_features].to_numpy(dtype="float32")
    X_test_sel = split.X_test[selected_features].to_numpy(dtype="float32")

    X_train_scaled, X_val_scaled, X_test_scaled, scaler = fit_and_apply_scaler(
        X_train_sel, X_val_sel, X_test_sel
    )

    X_train_bal, y_train_bal, smote_report = balance_training_data_with_smote(
        X_train_scaled,
        split.y_train,
        label_encoder=split.label_encoder,
        max_samples_per_class=smote_cap,
        random_state=RANDOM_STATE,
        save_report_and_plot=True,
    )

    X_train_seq, y_train_seq = build_flow_sequences(
        X_train_bal, y_train_bal, seq_len=seq_len, stride=seq_len, shuffle=True, random_state=RANDOM_STATE
    )
    X_val_seq, y_val_seq = build_flow_sequences(
        X_val_scaled, split.y_val, seq_len=seq_len, stride=seq_len, shuffle=False, random_state=RANDOM_STATE
    )
    X_test_seq, y_test_seq = build_flow_sequences(
        X_test_scaled, split.y_test, seq_len=seq_len, stride=seq_len, shuffle=False, random_state=RANDOM_STATE
    )

    class_names = [str(c) for c in split.label_encoder.classes_]

    preprocessing_config = {
        "random_state": RANDOM_STATE,
        "sequence_length": seq_len,
        "top_k_features": len(selected_features),
        "selected_features": selected_features,
        "classes": class_names,
        "smote_max_samples_per_class": smote_cap,
        "scaler_type": "StandardScaler",
        "split_sizes_flows": {
            "train_before_smote": int(len(split.y_train)),
            "train_after_smote": int(len(y_train_bal)),
            "val": int(len(split.y_val)),
            "test": int(len(split.y_test)),
        },
        "sequence_counts": {
            "train": int(len(y_train_seq)),
            "val": int(len(y_val_seq)),
            "test": int(len(y_test_seq)),
        },
        "dataset_summary": dataset_report,
        "smote_summary": smote_report,
        "feature_selection_method": fs_report["selection_method"],
    }

    save_preprocessing_artifacts(
        scaler=scaler,
        label_encoder=split.label_encoder,
        selected_features=selected_features,
        config_metadata=preprocessing_config,
        artifacts_dir=ARTIFACTS_DIR,
    )

    model, train_info = train_cnn_lstm(
        X_train_seq=X_train_seq,
        y_train_seq=y_train_seq,
        X_val_seq=X_val_seq,
        y_val_seq=y_val_seq,
        class_names=class_names,
        selected_features=selected_features,
        epochs=epochs,
        batch_size=batch_size,
    )

    eval_report = evaluate_model(
        model=model,
        X_test_seq=X_test_seq,
        y_test_seq=y_test_seq,
        class_names=class_names,
        training_info=train_info,
    )
    return eval_report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate Hybrid CNN-LSTM on CICIDS2017")
    parser.add_argument("--raw-dir", type=Path, default=RAW_DATA_DIR)
    parser.add_argument("--top-k", type=int, default=TOP_K_FEATURES)
    parser.add_argument("--seq-len", type=int, default=SEQUENCE_LENGTH)
    parser.add_argument("--smote-cap", type=int, default=SMOTE_MAX_SAMPLES_PER_CLASS)
    parser.add_argument("--epochs", type=int, default=25)
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--max-rows-per-file", type=int, default=None)
    args = parser.parse_args()

    result = run_training_pipeline(
        raw_dir=args.raw_dir,
        top_k=args.top_k,
        seq_len=args.seq_len,
        smote_cap=args.smote_cap,
        epochs=args.epochs,
        batch_size=args.batch_size,
        max_rows_per_file=args.max_rows_per_file,
    )
    print(json.dumps(result["overall_metrics"], indent=2))


if __name__ == "__main__":
    main()

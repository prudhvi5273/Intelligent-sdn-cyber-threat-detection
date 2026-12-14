"""Model evaluation, per-class reporting, confusion matrix, and training curve generation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import seaborn as sns
import torch
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from torch.utils.data import DataLoader, TensorDataset

from src.config import EVALUATION_REPORT_PATH, PLOTS_DIR, REPORTS_DIR
from src.models.cnn_lstm import HybridCNNLSTM
from src.utils.logger import get_logger

logger = get_logger("models.evaluator")


def evaluate_model(
    model: HybridCNNLSTM,
    X_test_seq: np.ndarray,
    y_test_seq: np.ndarray,
    class_names: List[str],
    training_info: Dict,
    batch_size: int = 512,
    report_path: Path = EVALUATION_REPORT_PATH,
    plots_dir: Path = PLOTS_DIR,
) -> Dict:
    """Evaluate trained HybridCNNLSTM on held-out test sequences and save metrics & plots."""
    device = next(model.parameters()).device
    model.eval()

    test_ds = TensorDataset(torch.from_numpy(X_test_seq).float())
    test_loader = DataLoader(test_ds, batch_size=batch_size, shuffle=False)

    all_preds = []
    all_probs = []
    with torch.no_grad():
        for (bx,) in test_loader:
            bx = bx.to(device)
            logits = model(bx)
            probs = torch.softmax(logits, dim=1)
            preds = torch.argmax(probs, dim=1)
            all_preds.append(preds.cpu().numpy())
            all_probs.append(probs.cpu().numpy())

    y_pred = np.concatenate(all_preds, axis=0)
    y_true = y_test_seq

    acc = float(accuracy_score(y_true, y_pred))
    prec_macro = float(precision_score(y_true, y_pred, average="macro", zero_division=0))
    rec_macro = float(recall_score(y_true, y_pred, average="macro", zero_division=0))
    f1_macro = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    prec_weighted = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    rec_weighted = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    f1_weighted = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))

    labels_idx = list(range(len(class_names)))
    cm = confusion_matrix(y_true, y_pred, labels=labels_idx)
    cls_report_dict = classification_report(
        y_true,
        y_pred,
        labels=labels_idx,
        target_names=class_names,
        output_dict=True,
        zero_division=0,
    )
    cls_report_text = classification_report(
        y_true,
        y_pred,
        labels=labels_idx,
        target_names=class_names,
        digits=4,
        zero_division=0,
    )

    plots_dir.mkdir(parents=True, exist_ok=True)
    history = training_info["history"]
    acc_plot = _plot_metric_curves(
        history["train_acc"],
        history["val_acc"],
        ylabel="Accuracy",
        title="Hybrid CNN-LSTM Training vs Validation Accuracy",
        out_path=plots_dir / "training_validation_accuracy.png",
    )
    loss_plot = _plot_metric_curves(
        history["train_loss"],
        history["val_loss"],
        ylabel="Cross-Entropy Loss",
        title="Hybrid CNN-LSTM Training vs Validation Loss",
        out_path=plots_dir / "training_validation_loss.png",
    )
    cm_plot = _plot_confusion_matrix(cm, class_names, plots_dir / "confusion_matrix.png")
    per_cls_plot = _plot_per_class_f1(cls_report_dict, class_names, plots_dir / "per_class_f1.png")

    report_path.parent.mkdir(parents=True, exist_ok=True)
    (report_path.parent / "classification_report.txt").write_text(cls_report_text, encoding="utf-8")

    evaluation_payload = {
        "num_test_sequences": int(len(y_true)),
        "num_classes": len(class_names),
        "class_names": class_names,
        "overall_metrics": {
            "accuracy": round(acc, 6),
            "precision_macro": round(prec_macro, 6),
            "recall_macro": round(rec_macro, 6),
            "f1_macro": round(f1_macro, 6),
            "precision_weighted": round(prec_weighted, 6),
            "recall_weighted": round(rec_weighted, 6),
            "f1_weighted": round(f1_weighted, 6),
        },
        "per_class_metrics": {
            name: {
                "precision": round(float(cls_report_dict[name]["precision"]), 4),
                "recall": round(float(cls_report_dict[name]["recall"]), 4),
                "f1_score": round(float(cls_report_dict[name]["f1-score"]), 4),
                "support": int(cls_report_dict[name]["support"]),
            }
            for name in class_names
            if name in cls_report_dict
        },
        "confusion_matrix": cm.tolist(),
        "training_summary": {
            "best_epoch": training_info.get("best_epoch"),
            "best_val_loss": training_info.get("best_val_loss"),
            "fit_diagnosis": training_info.get("fit_diagnosis"),
            "history": history,
        },
        "generated_plots": {
            "accuracy_graph": str(acc_plot),
            "loss_graph": str(loss_plot),
            "confusion_matrix": str(cm_plot),
            "per_class_f1": str(per_cls_plot),
        },
    }

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(evaluation_payload, indent=2), encoding="utf-8")
    logger.info("Evaluation complete -> Accuracy=%.4f, Macro F1=%.4f, Weighted F1=%.4f", acc, f1_macro, f1_weighted)
    return evaluation_payload


def _plot_metric_curves(train_vals: List[float], val_vals: List[float], ylabel: str, title: str, out_path: Path) -> Path:
    epochs = list(range(1, len(train_vals) + 1))
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.plot(epochs, train_vals, marker="o", label=f"Train {ylabel}")
    ax.plot(epochs, val_vals, marker="s", label=f"Validation {ylabel}")
    ax.set_xlabel("Epoch")
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.grid(True, linestyle="--", alpha=0.5)
    ax.legend()
    plt.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path


def _plot_confusion_matrix(cm: np.ndarray, class_names: List[str], out_path: Path) -> Path:
    row_sums = cm.sum(axis=1, keepdims=True)
    cm_norm = np.divide(cm.astype(np.float64), np.maximum(row_sums, 1))
    fig, ax = plt.subplots(figsize=(max(9, len(class_names) * 0.8), max(7, len(class_names) * 0.65)))
    sns.heatmap(
        cm_norm,
        annot=True,
        fmt=".2f",
        cmap="Blues",
        xticklabels=class_names,
        yticklabels=class_names,
        ax=ax,
    )
    ax.set_xlabel("Predicted Label")
    ax.set_ylabel("True Label")
    ax.set_title("Normalized Confusion Matrix (Test Set)")
    plt.xticks(rotation=35, ha="right", fontsize=8)
    plt.yticks(rotation=0, fontsize=8)
    plt.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path


def _plot_per_class_f1(cls_report: Dict, class_names: List[str], out_path: Path) -> Path:
    scores = [float(cls_report.get(c, {}).get("f1-score", 0.0)) for c in class_names]
    fig, ax = plt.subplots(figsize=(10, 5))
    bars = ax.bar(range(len(class_names)), scores, color="#2563eb")
    ax.set_xticks(range(len(class_names)))
    ax.set_xticklabels(class_names, rotation=35, ha="right", fontsize=8)
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("F1-Score")
    ax.set_title("Per-Class F1-Score on Held-Out Test Sequences")
    for bar, val in zip(bars, scores):
        ax.text(bar.get_x() + bar.get_width() / 2, val + 0.015, f"{val:.2f}", ha="center", va="bottom", fontsize=7)
    plt.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path

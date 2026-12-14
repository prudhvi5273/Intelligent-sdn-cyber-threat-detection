"""Training loop with early stopping, LR scheduling, and overfitting/underfitting diagnostics."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

from src.config import MODEL_PATH, RANDOM_STATE
from src.models.cnn_lstm import HybridCNNLSTM
from src.utils.logger import get_logger

logger = get_logger("models.trainer")


def set_deterministic_seed(seed: int = RANDOM_STATE) -> None:
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def train_cnn_lstm(
    X_train_seq: np.ndarray,
    y_train_seq: np.ndarray,
    X_val_seq: np.ndarray,
    y_val_seq: np.ndarray,
    class_names: List[str],
    selected_features: List[str],
    epochs: int = 25,
    batch_size: int = 256,
    learning_rate: float = 1e-3,
    patience: int = 6,
    model_save_path: Path = MODEL_PATH,
) -> Tuple[HybridCNNLSTM, Dict]:
    """Train HybridCNNLSTM on sequential flow windows and save the best validation checkpoint."""
    set_deterministic_seed(RANDOM_STATE)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    logger.info("Training HybridCNNLSTM on device=%s | Train seqs=%d | Val seqs=%d", device, len(X_train_seq), len(X_val_seq))

    train_ds = TensorDataset(
        torch.from_numpy(X_train_seq).float(),
        torch.from_numpy(y_train_seq).long(),
    )
    val_ds = TensorDataset(
        torch.from_numpy(X_val_seq).float(),
        torch.from_numpy(y_val_seq).long(),
    )

    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, drop_last=False)
    val_loader = DataLoader(val_ds, batch_size=batch_size, shuffle=False, drop_last=False)

    num_features = X_train_seq.shape[2]
    seq_len = X_train_seq.shape[1]
    num_classes = len(class_names)

    model = HybridCNNLSTM(num_features=num_features, num_classes=num_classes).to(device)
    criterion = nn.CrossEntropyLoss()
    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(
        optimizer, mode="min", factor=0.5, patience=2
    )

    history = {
        "train_loss": [],
        "val_loss": [],
        "train_acc": [],
        "val_acc": [],
        "lr": [],
    }

    best_val_loss = float("inf")
    best_epoch = 0
    best_state = copy.deepcopy(model.state_dict())
    no_improve = 0

    for epoch in range(1, epochs + 1):
        model.train()
        train_loss_sum = 0.0
        train_correct = 0
        train_total = 0

        for bx, by in train_loader:
            bx = bx.to(device)
            by = by.to(device)
            optimizer.zero_grad()
            logits = model(bx)
            loss = criterion(logits, by)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=2.0)
            optimizer.step()

            train_loss_sum += float(loss.item()) * len(by)
            preds = torch.argmax(logits, dim=1)
            train_correct += int((preds == by).sum().item())
            train_total += len(by)

        train_loss = train_loss_sum / max(train_total, 1)
        train_acc = train_correct / max(train_total, 1)

        model.eval()
        val_loss_sum = 0.0
        val_correct = 0
        val_total = 0
        with torch.no_grad():
            for bx, by in val_loader:
                bx = bx.to(device)
                by = by.to(device)
                logits = model(bx)
                loss = criterion(logits, by)
                val_loss_sum += float(loss.item()) * len(by)
                preds = torch.argmax(logits, dim=1)
                val_correct += int((preds == by).sum().item())
                val_total += len(by)

        val_loss = val_loss_sum / max(val_total, 1)
        val_acc = val_correct / max(val_total, 1)
        current_lr = float(optimizer.param_groups[0]["lr"])

        history["train_loss"].append(train_loss)
        history["val_loss"].append(val_loss)
        history["train_acc"].append(train_acc)
        history["val_acc"].append(val_acc)
        history["lr"].append(current_lr)

        scheduler.step(val_loss)
        logger.info(
            "Epoch %02d/%02d | Train Loss: %.4f Acc: %.4f | Val Loss: %.4f Acc: %.4f | LR: %.6f",
            epoch,
            epochs,
            train_loss,
            train_acc,
            val_loss,
            val_acc,
            current_lr,
        )

        if val_loss < best_val_loss - 1e-4:
            best_val_loss = val_loss
            best_epoch = epoch
            best_state = copy.deepcopy(model.state_dict())
            no_improve = 0
        else:
            no_improve += 1
            if no_improve >= patience:
                logger.info("Early stopping triggered at epoch %d (best epoch %d).", epoch, best_epoch)
                break

    model.load_state_dict(best_state)
    model_save_path.parent.mkdir(parents=True, exist_ok=True)
    checkpoint = {
        "model_state_dict": model.state_dict(),
        "num_features": num_features,
        "num_classes": num_classes,
        "seq_len": seq_len,
        "class_names": class_names,
        "selected_features": selected_features,
        "best_epoch": best_epoch,
        "best_val_loss": best_val_loss,
        "history": history,
    }
    torch.save(checkpoint, model_save_path)
    logger.info("Saved trained HybridCNNLSTM checkpoint to %s", model_save_path)

    fit_summary = _assess_fit_diagnosis(history, best_epoch)
    return model, {"history": history, "best_epoch": best_epoch, "best_val_loss": best_val_loss, "fit_diagnosis": fit_summary}


def _assess_fit_diagnosis(history: Dict[str, List[float]], best_epoch: int) -> Dict:
    """Assess overfitting or underfitting from train vs validation curves."""
    idx = max(0, best_epoch - 1)
    train_acc = history["train_acc"][idx]
    val_acc = history["val_acc"][idx]
    train_loss = history["train_loss"][idx]
    val_loss = history["val_loss"][idx]
    acc_gap = train_acc - val_acc

    if train_acc < 0.70 and val_acc < 0.70:
        status = "possible_underfitting"
    elif acc_gap > 0.08 or (val_loss > train_loss * 1.5 and acc_gap > 0.05):
        status = "mild_or_moderate_overfitting"
    else:
        status = "well_generalized"

    return {
        "status": status,
        "best_epoch": best_epoch,
        "train_acc_at_best": round(float(train_acc), 4),
        "val_acc_at_best": round(float(val_acc), 4),
        "accuracy_gap": round(float(acc_gap), 4),
        "train_loss_at_best": round(float(train_loss), 4),
        "val_loss_at_best": round(float(val_loss), 4),
    }

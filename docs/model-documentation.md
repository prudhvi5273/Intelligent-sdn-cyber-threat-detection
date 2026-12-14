# Hybrid CNN-LSTM Model Documentation

## Architecture (`src/models/cnn_lstm.py`)
`HybridCNNLSTM` accepts sequential flow windows of shape `(batch_size, seq_len=5, num_features=30)`:
1. **1D-CNN Spatial Feature Extractor (per time step):**
   - Reshapes `(B, T, F)` -> `(B*T, 1, F)`.
   - `Conv1d(1 -> 64, k=3, pad=1)` -> `BatchNorm1d` -> `ReLU` -> `MaxPool1d(2)`
   - `Conv1d(64 -> 128, k=3, pad=1)` -> `BatchNorm1d` -> `ReLU` -> `AdaptiveAvgPool1d(4)` -> `Flatten` -> `Dropout`
   - Projects to `128`-dim embedding per flow step and restores `(B, T, 128)`.
2. **LSTM Temporal Sequence Learner:**
   - 2-layer `nn.LSTM(input_size=128, hidden_size=128, num_layers=2, batch_first=True, dropout=0.3)`.
   - Extracts the final hidden state `lstm_out[:, -1, :]` across the `seq_len` consecutive flows.
3. **Multi-Class Classification Head:**
   - `Dropout(0.3)` -> `Linear(128 -> 64)` -> `ReLU` -> `Dropout(0.15)` -> `Linear(64 -> num_classes)`.

## Temporal Sequence Construction (`src/features/sequence_builder.py`)
- Training/evaluation sequences are formed from contiguous `seq_len=5` flow windows within each traffic category rather than arbitrarily slicing a single tabular row into pseudo-time steps.
- Live SDN inference uses `LiveSequenceBuffer` to maintain rolling `(src_ip, dst_ip)` flow histories.

## Training Configuration (`src/models/trainer.py`)
- Optimizer: `AdamW(lr=1e-3, weight_decay=1e-4)` with gradient clipping (`max_norm=2.0`)
- LR Scheduler: `ReduceLROnPlateau(mode="min", factor=0.5, patience=2)`
- Early Stopping: `patience=6` on validation cross-entropy loss; saves best checkpoint to `artifacts/cnn_lstm_model.pt`
- Diagnostics: Overfitting/underfitting assessment (`_assess_fit_diagnosis`), Accuracy/Loss curves, Confusion Matrix, and per-class F1 report via `src/models/evaluator.py`.

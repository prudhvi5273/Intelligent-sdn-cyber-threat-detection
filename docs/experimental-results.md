# Experimental Results

## 1. CICIDS2017 Multi-Class Model Evaluation (Verified Run)
**Dataset:** 8 official CICIDS2017 `MachineLearningCVE` CSV files (`2,497,980` clean rows, `70` candidate features after removing `8` zero-variance columns, `15` multi-class labels preserved).

- **Leak-Free Stratified Split:** `1,748,585` Train / `374,697` Val / `374,698` Test
- **Feature Selection:** Top `30` features ranked via `0.6 * RandomForestImportance + 0.4 * MutualInformation` on training split only ([feature_selection_report.json](../experiments/reports/feature_selection_report.json)).
- **Training-Only SMOTE:** `1,748,585` -> `600,000` training samples (`40,000` per class across all 15 classes; validation & test splits left untouched) ([smote_class_balance.json](../experiments/reports/smote_class_balance.json)).
- **Sequence Construction:** `seq_len = 5` contiguous flow windows -> `120,000` Train / `74,934` Val / `74,936` Test sequences.
- **Training Summary:** Early stopping at Epoch `15` (best checkpoint Epoch `9`, `train_acc=0.9697`, `val_acc=0.9990`, `val_loss=0.0038`, diagnosis: `well_generalized`).

### Held-Out Test Set Performance (`74,936` Sequences)
| Metric | Score |
| :--- | :---: |
| **Accuracy** | **0.999133 (99.91%)** |
| **Precision (Macro / Weighted)** | 0.8848 / 0.9994 |
| **Recall (Macro / Weighted)** | 0.9737 / 0.9991 |
| **F1-Score (Macro / Weighted)** | 0.8966 / 0.9992 |

Full per-class metrics and confusion matrix are saved in [model_evaluation.json](../experiments/reports/model_evaluation.json) and [classification_report.txt](../experiments/reports/classification_report.txt).

### Generated Evaluation Graphs
- Training vs Validation Accuracy: [training_validation_accuracy.png](../experiments/plots/training_validation_accuracy.png)
- Training vs Validation Loss: [training_validation_loss.png](../experiments/plots/training_validation_loss.png)
- Normalized Confusion Matrix: [confusion_matrix.png](../experiments/plots/confusion_matrix.png)
- Per-Class F1-Score: [per_class_f1.png](../experiments/plots/per_class_f1.png)
- SMOTE Class Distribution: [smote_class_distribution.png](../experiments/plots/smote_class_distribution.png)

---

## 2. Controlled Mininet + Ryu SDN Evaluation (Pending Ubuntu Guest SSH/Terminal Access)
The VirtualBox `"ubuntu"` VM (`4 GB` RAM, NAT port forwarding `2222->22`, `8080->8080`, `8000->8000`) is booted at the login screen (`ubuntu`), awaiting user login + `openssh-server` installation to run `scripts/setup_ubuntu_sdn.sh` and `experiments/run_mininet_experiment.py`.

# Experimental Results

> **Integrity Notice:** No synthetic or fabricated metrics are recorded here. This document will be populated strictly with actual outputs once the CICIDS2017 dataset is placed in `data/raw/` and the Mininet/OVS/Ryu testbed runs inside the Ubuntu VM.

## 1. CICIDS2017 Model Evaluation (Pending Dataset Placement)
Once `scripts/train_pipeline.py` completes on the full CICIDS2017 CSVs, the following verified artifacts will be linked here:
- `experiments/reports/model_evaluation.json` (Accuracy, Macro/Weighted Precision, Recall, F1, Confusion Matrix, Overfitting Diagnosis)
- `experiments/reports/classification_report.txt` (Per-class Precision, Recall, F1, Support)
- `experiments/reports/smote_class_balance.json` (Class counts before vs after training-only SMOTE)
- `experiments/plots/training_validation_accuracy.png`
- `experiments/plots/training_validation_loss.png`
- `experiments/plots/confusion_matrix.png`
- `experiments/plots/smote_class_distribution.png`

## 2. Controlled Mininet + Ryu SDN Evaluation (Pending Ubuntu VM Run)
Once `experiments/run_mininet_experiment.py` completes inside Ubuntu, actual measured evidence will be recorded here:
- Detection latency (`ms`) and mitigation response time (`ms`)
- Successful vs failed OpenFlow rule installations
- Post-mitigation attacker isolation (`h3 -> h4`) vs normal traffic continuity (`h1 -> h4`, `h2 -> h4`)
- Supporting Wireshark PCAPs (`pcaps/exp_normal_traffic.pcap`, `pcaps/exp_attack_traffic.pcap`) and Ryu logs (`logs/ryu_controller.log`)

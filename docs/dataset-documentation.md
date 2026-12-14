# CICIDS2017 Dataset & Preprocessing Documentation

## Dataset Overview
- **Dataset:** CICIDS2017 (`MachineLearningCVE` CSV files, 8 capture files covering Monday–Friday traffic).
- **Target Classes Preserved:** Multi-class labels (`BENIGN`, `DDoS`, `PortScan`, `Bot`, `Infiltration`, `Web Attack - Brute Force`, `Web Attack - XSS`, `Web Attack - Sql Injection`, `FTP-Patator`, `SSH-Patator`, `DoS slowloris`, `DoS Slowhttptest`, `DoS Hulk`, `DoS GoldenEye`, `Heartbleed`).

## Acquisition Instructions
See [data/README.md](../data/README.md) for download steps (official UNB CIC portal or Kaggle CLI).

## Leak-Free Preprocessing Pipeline (`src/data/dataset.py`, `src/data/preprocessing.py`)
1. **Header & Label Cleanup:** Strips leading/trailing spaces in CSV headers, removes duplicated embedded header rows, normalizes mojibake characters in `Web Attack` labels.
2. **Identifier Removal:** Drops `Flow ID`, `Source IP`, `Destination IP`, `Timestamp` if present so the model generalizes across network topologies rather than memorizing dataset IPs.
3. **Numerical Sanitization:** Converts all feature columns to `float32`, replaces `inf` / `-inf` with `NaN`, drops invalid rows, removes duplicate rows, and prunes zero-variance constant columns.
4. **Stratified Split (70% Train / 15% Val / 15% Test):** Executed **before** feature selection, scaling, or SMOTE to strictly prevent data leakage.
5. **Feature Selection (`src/features/feature_selection.py`):** Ranks features using `0.6 * RandomForestImportance + 0.4 * MutualInformation` fitted **only on the training split**, selecting `TOP_K_FEATURES = 30` and preserving core traffic statistics.
6. **Standardization:** Fits `StandardScaler` **only on the training split** and transforms train/val/test identically.
7. **SMOTE Balancing (`src/features/smote_balancer.py`):** Applied **strictly to training features**, capping ultra-large classes at `50,000` samples for 16 GB RAM efficiency while oversampling minority attack classes and logging before/after counts to `experiments/reports/smote_class_balance.json` and `experiments/plots/smote_class_distribution.png`.

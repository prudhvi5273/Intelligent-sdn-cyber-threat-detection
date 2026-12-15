"""CICIDS2017 dataset acquisition, inspection, cleaning, and memory-efficient loading."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from src.config import RAW_DATA_DIR, REPORTS_DIR
from src.utils.logger import get_logger

logger = get_logger("data.dataset")

NON_FEATURE_COLUMNS = {
    "Flow ID",
    "Source IP",
    "Src IP",
    "Destination IP",
    "Dst IP",
    "Timestamp",
}

EXPECTED_CORE_FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Packet Length Mean",
    "Packet Length Std",
    "Flow IAT Mean",
    "Flow IAT Std",
]


def normalize_label(label: object) -> str:
    """Normalize CICIDS2017 label strings (fix mojibake/en-dash variants in Web Attack labels)."""
    text = str(label).strip()
    text = text.replace("\ufffd", "-").replace("\u2013", "-").replace("\x96", "-")
    text = re.sub(r"Web Attack\s*[^\w\s]+\s*", "Web Attack - ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def discover_csv_files(raw_dir: Path = RAW_DATA_DIR) -> List[Path]:
    """Return sorted list of CICIDS2017 CSV files in raw_dir."""
    if not raw_dir.exists():
        return []
    files = sorted(raw_dir.rglob("*.csv"))
    return [f for f in files if f.is_file() and f.stat().st_size > 0]


def print_acquisition_instructions(raw_dir: Path = RAW_DATA_DIR) -> str:
    """Return clear instructions for obtaining CICIDS2017 CSV files."""
    msg = (
        "CICIDS2017 CSV files were not found.\n"
        f"Place the CICIDS2017 MachineLearningCVE CSV files inside:\n  {raw_dir}\n\n"
        "Recommended sources:\n"
        "  1. Official UNB CICIDS2017 portal: https://www.unb.ca/cic/datasets/ids-2017.html\n"
        "     (Download MachineLearningCSV.zip and extract the 8 *.pcap_ISCX.csv files)\n"
        "  2. Kaggle CLI (if configured with ~/.kaggle/kaggle.json):\n"
        "     kaggle datasets download -d cicdataset/cicids2017 -p data/raw --unzip\n"
    )
    return msg


def load_and_clean_cicids2017(
    raw_dir: Path = RAW_DATA_DIR,
    max_rows_per_file: Optional[int] = None,
    save_inspection_report: bool = True,
) -> Tuple[pd.DataFrame, Dict]:
    """Load CICIDS2017 CSVs, clean NaN/Inf/duplicates, normalize labels, and return DataFrame + audit report.

    Preserves all multi-class labels and returns numeric features cast to float32 for 16 GB RAM efficiency.
    """
    csv_files = discover_csv_files(raw_dir)
    if not csv_files:
        raise FileNotFoundError(print_acquisition_instructions(raw_dir))

    frames: List[pd.DataFrame] = []
    file_stats: List[Dict] = []

    for csv_path in csv_files:
        logger.info("Loading CICIDS2017 file: %s", csv_path.name)
        df = pd.read_csv(
            csv_path,
            encoding="latin1",
            low_memory=False,
            na_values=["Infinity", "infinity", "inf", "-inf", "NaN", "nan"],
            nrows=max_rows_per_file,
        )
        df.columns = [str(c).strip() for c in df.columns]

        if "Label" not in df.columns:
            logger.warning("Skipping %s because 'Label' column is missing.", csv_path.name)
            continue

        # Drop repeated header rows if concatenated inside CSV
        df = df[df["Label"].astype(str).str.strip() != "Label"].copy()
        df["Label"] = df["Label"].map(normalize_label)

        raw_rows = len(df)
        # Preserve optional metadata for temporal ordering before model feature extraction
        drop_cols = [c for c in NON_FEATURE_COLUMNS if c in df.columns]
        if drop_cols:
            df = df.drop(columns=drop_cols)

        # Convert any remaining object-typed feature columns to numeric cleanly
        feature_cols = [c for c in df.columns if c != "Label"]
        for col in feature_cols:
            if df[col].dtype == object or str(df[col].dtype) == "str":
                df[col] = pd.to_numeric(df[col], errors="coerce")

        df[feature_cols] = df[feature_cols].replace([np.inf, -np.inf], np.nan)
        nan_rows = int(df[feature_cols].isna().any(axis=1).sum())
        df = df.dropna(subset=feature_cols)

        before_dup = len(df)
        df = df.drop_duplicates()
        dup_rows = int(before_dup - len(df))

        for col in feature_cols:
            df[col] = df[col].astype(np.float32)

        file_stats.append(
            {
                "file": csv_path.name,
                "raw_rows": raw_rows,
                "nan_or_inf_rows_removed": nan_rows,
                "duplicate_rows_removed": dup_rows,
                "clean_rows": len(df),
            }
        )
        frames.append(df)

    if not frames:
        raise ValueError("No valid CICIDS2017 CSV files with a 'Label' column could be loaded.")

    combined = pd.concat(frames, ignore_index=True)
    before_global_dup = len(combined)
    combined = combined.drop_duplicates().reset_index(drop=True)
    global_dups = int(before_global_dup - len(combined))

    # Drop constant zero-variance columns (e.g., Bwd PSH Flags / Fwd Avg Bulk Rate if all zero)
    feature_cols = [c for c in combined.columns if c != "Label"]
    zero_var_cols = [c for c in feature_cols if combined[c].nunique(dropna=True) <= 1]
    if zero_var_cols:
        logger.info("Removing %d zero-variance columns: %s", len(zero_var_cols), zero_var_cols)
        combined = combined.drop(columns=zero_var_cols)

    class_counts = combined["Label"].value_counts().to_dict()
    report = {
        "files_loaded": len(file_stats),
        "per_file_stats": file_stats,
        "global_duplicates_removed": global_dups,
        "zero_variance_columns_removed": zero_var_cols,
        "final_shape": [int(combined.shape[0]), int(combined.shape[1])],
        "num_features": int(combined.shape[1] - 1),
        "num_classes": int(len(class_counts)),
        "class_distribution": {str(k): int(v) for k, v in class_counts.items()},
    }

    if save_inspection_report:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        out_path = REPORTS_DIR / "dataset_inspection.json"
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        logger.info("Saved dataset inspection report to %s", out_path)

    return combined, report

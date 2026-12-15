"""Reproducible downloader for the 8 CICIDS2017 MachineLearningCVE CSV files."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.config import RAW_DATA_DIR
from src.utils.logger import get_logger

logger = get_logger("scripts.download_dataset")

BASE_URL = "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main"
CICIDS2017_FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
]


def download_cicids2017(target_dir: Path = RAW_DATA_DIR, timeout_sec: int = 120) -> list[Path]:
    """Stream all 8 CICIDS2017 CSV files into target_dir if not already present."""
    target_dir.mkdir(parents=True, exist_ok=True)
    saved: list[Path] = []

    for filename in CICIDS2017_FILES:
        out_path = target_dir / filename
        if out_path.exists() and out_path.stat().st_size > 100_000:
            logger.info("Already exists (%d bytes): %s", out_path.stat().st_size, filename)
            saved.append(out_path)
            continue

        url = f"{BASE_URL}/{filename}"
        logger.info("Downloading %s ...", filename)
        tmp_path = out_path.with_suffix(".csv.part")
        with requests.get(url, stream=True, timeout=timeout_sec) as resp:
            resp.raise_for_status()
            with tmp_path.open("wb") as fh:
                for chunk in resp.iter_content(chunk_size=1024 * 1024):
                    if chunk:
                        fh.write(chunk)
        tmp_path.replace(out_path)
        logger.info("Saved %s (%d bytes)", filename, out_path.stat().st_size)
        saved.append(out_path)

    return saved


def main() -> None:
    parser = argparse.ArgumentParser(description="Download CICIDS2017 CSVs into data/raw")
    parser.add_argument("--out-dir", type=Path, default=RAW_DATA_DIR)
    args = parser.parse_args()
    files = download_cicids2017(args.out_dir)
    print(f"Verified {len(files)} CICIDS2017 CSV files in {args.out_dir}")


if __name__ == "__main__":
    main()

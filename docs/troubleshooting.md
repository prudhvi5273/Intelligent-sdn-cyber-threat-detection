# Troubleshooting & Debugging History

## Issue 1: `scapy.all` Hanging During `pytest` Collection on Windows 11
- **Symptom:** Importing `from scapy.all import ...` inside `src/capture/flow_extractor.py` and `tests/test_capture_and_sdn.py` caused `pytest` collection to stall for 120s+ on Windows while Scapy probed Npcap/interface routing tables.
- **Root Cause:** `scapy.all` eagerly loads all protocol layers and Windows host interface/route tables on import.
- **Fix:** Replaced `scapy.all` with targeted imports (`scapy.layers.inet`, `scapy.packet.Packet`, `scapy.utils.rdpcap`/`wrpcap`). `pytest` runtime dropped to ~18.6s.

## Issue 2: Windows Store Python Alias Blocked Inside Restricted Sandbox
- **Symptom:** Running `python.exe` or `.venv\Scripts\python.exe` inside the sandboxed terminal failed with `The file cannot be accessed by the system` because the base interpreter lives under `%LOCALAPPDATA%\Microsoft\WindowsApps`.
- **Fix:** Run `.venv\Scripts\python.exe` outside the sandbox when invoking WindowsApps-linked Python binaries.

## Issue 3: Synthetic Test Reports Polluting `experiments/reports/`
- **Symptom:** Running `evaluate_model()` in unit tests wrote `classification_report.txt` into the global `experiments/reports/` folder instead of the test's temporary directory.
- **Fix:** Updated `src/models/evaluator.py` to write `classification_report.txt` into `report_path.parent`.

## Issue 4: Ryu Compatibility on Ubuntu 24.04 (Python 3.12+)
- **Note:** Classic `ryu` uses legacy `eventlet`/`setuptools` internals incompatible with Python 3.12+. `src/sdn/ryu_controller.py` and `requirements-sdn.txt` support automatic fallback to `os-ken` (`osken-manager`) on Python `>=3.12` while keeping full OpenFlow 1.3 compatibility.

## Issue 5: Official UNB CICIDS2017 Mirror Timeout
- **Symptom:** `Invoke-WebRequest -Method Head` to `cicresearch.ca` hung without response.
- **Mitigation:** Documented manual UNB portal and Kaggle CLI (`cicdataset/cicids2017`) acquisition in `data/README.md`.

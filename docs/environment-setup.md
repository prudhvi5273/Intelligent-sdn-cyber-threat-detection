# Environment Setup & Verification Guide

## 1. Inspected Host Environment (Windows 11)
- **OS & Hardware:** Windows 11, 15.72 GB RAM, 13th Gen Intel Core i5-1335U (12 logical cores), ~124.75 GB free disk space.
- **Python (Host):** `3.13.14` isolated inside `.venv` (`requirements.txt`).
- **Wireshark / TShark:** `TShark (Wireshark) 4.6.9` at `C:\Program Files\Wireshark\tshark.exe` (with Npcap `1.88`).
- **WSL2:** Not installed on host.
- **VirtualBox:** `7.1.8r168469` with Host-Only Ethernet Adapter (`192.168.56.1/24`) and an existing `"ubuntu"` VM (`Ubuntu_64`, 4 GB RAM, 2 CPUs, 25 GB VDI).

## 2. Windows ML/Dashboard Virtual Environment Setup
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v
```

## 3. Ubuntu VM Setup (Mininet + Open vSwitch + Ryu + tshark)
Mininet and Open vSwitch require Linux kernel network namespaces and OVS kernel datapaths; they cannot run natively on Windows 11.

Inside the VirtualBox `"ubuntu"` VM (with the project directory shared or cloned):
```bash
chmod +x scripts/setup_ubuntu_sdn.sh
./scripts/setup_ubuntu_sdn.sh
```
This installs:
- `mininet`, `openvswitch-switch`, `tshark`, `hping3`, `curl`
- `.venv-sdn` with `ryu` (Python `<3.12`) or `os-ken` (Python `>=3.12`), `scapy`, `torch`, `scikit-learn`, `fastapi`, `uvicorn`

### Resource Optimization for 16 GB RAM
- VirtualBox VM allocated `4096 MB` RAM (`~11.7 GB` left for Windows host).
- CICIDS2017 numeric columns downcast to `float32`.
- SMOTE capped via `SMOTE_MAX_SAMPLES_PER_CLASS = 50000` in `src/config.py`.
- Feature selection ranks on a stratified `120,000`-row training subsample.

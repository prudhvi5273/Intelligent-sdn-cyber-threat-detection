#!/usr/bin/env bash
set -euo pipefail

echo "[1/4] Updating apt and installing Mininet, Open vSwitch, tshark, and networking tools..."
sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y mininet openvswitch-switch tshark hping3 curl python3-pip python3-venv rsync

echo "[2/4] Enabling Open vSwitch service..."
sudo systemctl enable openvswitch-switch
sudo systemctl start openvswitch-switch
sudo ovs-vsctl show

echo "[3/4] Creating Python virtual environment for Ryu/os-ken SDN & Inference..."
VENV_DIR=".venv-sdn"
if df -T . | awk 'NR==2 {print $2}' | grep -qi "vboxsf"; then
  VENV_DIR="$HOME/.venv-sdn"
  echo "Detected vboxsf mount; creating venv on native ext4 at $VENV_DIR"
fi
python3 -m venv --system-site-packages "$VENV_DIR"
source "$VENV_DIR/bin/activate"
pip install --upgrade pip
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements-sdn.txt

echo "[4/4] Verification..."
mn --version
tshark --version | head -n 2
python -c "import torch, sklearn, scapy, mininet; print('ML/Capture/Mininet imports OK')"
which ryu-manager || which osken-manager || true
echo "Ubuntu SDN environment setup complete."

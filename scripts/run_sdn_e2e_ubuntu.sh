#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="${1:-/media/sf_finalyear_project}"
WORK_DIR="$HOME/finalyear_project"

echo "[1/5] Syncing project code and trained model artifacts into $WORK_DIR ..."
mkdir -p "$WORK_DIR"
rsync -a --delete \
  --exclude '.venv/' \
  --exclude '.venv-sdn/' \
  --exclude 'data/raw/' \
  --exclude '__pycache__/' \
  "$SRC_DIR/" "$WORK_DIR/"

cd "$WORK_DIR"
chmod +x scripts/setup_ubuntu_sdn.sh

echo "[2/5] Installing Mininet, Open vSwitch, tshark, and Ryu/os-ken dependencies..."
./scripts/setup_ubuntu_sdn.sh

VENV_BIN="$WORK_DIR/.venv-sdn/bin"
if [ ! -d "$VENV_BIN" ] && [ -d "$HOME/.venv-sdn/bin" ]; then
  VENV_BIN="$HOME/.venv-sdn/bin"
fi

echo "[3/5] Starting SDN Controller on OF:6653 and REST:8080..."
mkdir -p logs pcaps experiments/reports
if command -v ryu-manager >/dev/null 2>&1; then
  ryu-manager src/sdn/ryu_controller.py --wsapi-port 8080 --ofp-tcp-listen-port 6653 > logs/ryu_stdout.log 2>&1 &
elif [ -x "$VENV_BIN/ryu-manager" ]; then
  "$VENV_BIN/ryu-manager" src/sdn/ryu_controller.py --wsapi-port 8080 --ofp-tcp-listen-port 6653 > logs/ryu_stdout.log 2>&1 &
else
  "$VENV_BIN/python" src/sdn/ryu_controller.py --wsapi-port 8080 --ofp-tcp-listen-port 6653 > logs/ryu_stdout.log 2>&1 &
fi
RYU_PID=$!
trap 'kill $RYU_PID 2>/dev/null || true' EXIT

for _ in $(seq 1 20); do
  if curl -s http://127.0.0.1:8080/ids/status >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "[4/5] Running controlled Mininet + Wireshark + CNN-LSTM mitigation experiment..."
sudo "$VENV_BIN/python" experiments/run_mininet_experiment.py

echo "[5/5] Copying generated PCAPs, logs, and reports back to $SRC_DIR ..."
if [ -d "$SRC_DIR" ] && [ "$SRC_DIR" != "$WORK_DIR" ]; then
  cp -f experiments/reports/mininet_e2e_experiment.json "$SRC_DIR/experiments/reports/" 2>/dev/null || true
  cp -f pcaps/*.pcap "$SRC_DIR/pcaps/" 2>/dev/null || true
  cp -f logs/ryu* logs/detections.jsonl logs/mitigation_client.jsonl logs/telemetry.db "$SRC_DIR/logs/" 2>/dev/null || true
fi

echo "End-to-end SDN experiment completed successfully."

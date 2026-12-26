#!/usr/bin/env bash
set -euo pipefail

cd /home/ubuntu/finalyear_project
mkdir -p logs pcaps experiments/reports

echo "[1/5] Cleaning stale Mininet state (sudo mn -c)..."
sudo mn -c

echo "[2/5] Stopping any stale controller and starting OS-Ken detached..."
pkill -f ryu_controller.py 2>/dev/null || true
sleep 1
nohup setsid /home/ubuntu/.venv-sdn/bin/python src/sdn/ryu_controller.py \
  --wsapi-port 8080 --ofp-tcp-listen-port 6653 \
  </dev/null >logs/ryu_stdout.log 2>&1 &

echo "[3/5] Waiting for OpenFlow (:6653) and REST API (:8080)..."
READY=0
for _ in $(seq 1 20); do
  if curl -sf http://127.0.0.1:8080/ids/status >/dev/null 2>&1 && ss -tln | grep -q ":6653 "; then
    READY=1
    break
  fi
  sleep 1
done

if [ "$READY" -ne 1 ]; then
  echo "ERROR: OS-Ken controller failed to start. Check logs/ryu_stdout.log:"
  cat logs/ryu_stdout.log || true
  exit 1
fi

echo "Controller UP:"
curl -sf http://127.0.0.1:8080/ids/status
echo ""
ss -tln | grep -E "6653|8080"

echo "[4/5] Running isolated Mininet + Wireshark + CNN-LSTM mitigation experiment..."
sudo /home/ubuntu/.venv-sdn/bin/python experiments/run_mininet_experiment.py

echo "[5/5] Verifying generated artifacts..."
ls -lh pcaps/*.pcap experiments/reports/mininet_e2e_experiment.json logs/ryu_controller.log
echo "FINAL_EXPERIMENT_OK"

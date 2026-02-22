#!/usr/bin/env bash
set -euo pipefail
# Usage: ./run_demo.sh <iface> <duration>
# This will run the detector (as root) for <duration> seconds and generate demo traffic.

IFACE=${1:-eth0}
DURATION=${2:-20}

if [ -f "venv/bin/activate" ]; then
  # shellcheck disable=SC1091
  source venv/bin/activate
fi

DETECTOR=venv/bin/python
DETECTOR_SCRIPT=scripts/live_detect.py
DEMO_SCRIPT=scripts/demo_generate_traffic.py

echo "[*] Starting detector on interface $IFACE for $DURATION seconds"
sudo "$DETECTOR" "$DETECTOR_SCRIPT" --iface "$IFACE" --duration "$DURATION" --verbose &
DETECTOR_PID=$!

# Give detector a moment to start
sleep 2

echo "[*] Generating demo traffic (DNS + HTTP)"
python3 "$DEMO_SCRIPT" --dns-count 50 --http-count 50 --delay 0.1

echo "[*] Waiting for detector to finish"
wait $DETECTOR_PID || true

echo "[*] Demo finished"

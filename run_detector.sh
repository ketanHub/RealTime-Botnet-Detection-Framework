#!/usr/bin/env bash
set -euo pipefail
# Usage: ./run_detector.sh [duration_seconds] [script_path]
# Defaults: duration=10, script=scripts/live_detect.py

DURATION=${1:-10}
SCRIPT=${2:-scripts/live_detect.py}

# Activate venv if present
if [ -f "venv/bin/activate" ]; then
  # shellcheck disable=SC1091
  source "venv/bin/activate"
fi

if [ "$EUID" -ne 0 ]; then
  echo "[*] Not root — re-running with sudo for live capture (duration ${DURATION}s): $SCRIPT"
  exec sudo -E timeout "${DURATION}s" python3 "$SCRIPT"
else
  echo "[*] Running as root (duration ${DURATION}s): $SCRIPT"
  exec timeout "${DURATION}s" python3 "$SCRIPT"
fi

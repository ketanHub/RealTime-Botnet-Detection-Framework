# Live Botnet Detection

This repository contains a simple passive live network traffic analyzer for detecting botnet-like behavior using heuristic thresholds. The main scripts are:

- `live_botnet_detector.py` — project root detector (uses scapy to sniff live traffic or fallback to `live_traffic.pcap`).
- `scripts/live_detect.py` — improved detector with CLI (`--iface`, `--duration`, `--verbose`).
- `run_detector.sh` — helper script to run the detector with sudo and duration.

Usage examples:

```bash
# Use pcap fallback (no sudo)
venv/bin/python scripts/live_detect.py --duration 2

# Live capture on eth0 for 10s (prompts for sudo)
sudo venv/bin/python scripts/live_detect.py --iface eth0 --duration 10 --verbose

# Or use helper
chmod +x run_detector.sh
./run_detector.sh 10 scripts/live_detect.py
```

Notes:
- To capture live traffic you must run as root (sudo) and select a real network interface (not `lo` unless you want loopback traffic).
- If you see the fallback message, the script read `live_traffic.pcap` instead of capturing live network traffic.

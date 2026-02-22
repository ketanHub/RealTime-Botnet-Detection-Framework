#!/usr/bin/env python3
"""
Live Botnet Detection Engine
Author: Ketan Dipak Khandekar
Description:
    Passive live network traffic analyzer for detecting
    botnet-like behavior using heuristic thresholds.
"""

from scapy.all import sniff, IP, TCP, UDP, DNS, get_if_list, rdpcap
import os
from collections import defaultdict, deque
import time
import threading
import signal
import sys

# ==================================================
# Startup
# ==================================================
print("\n[*] Starting Live Botnet Detection Engine")

# Auto-detect network interface
try:
    IFACE = get_if_list()[0]
except Exception:
    IFACE = "eth0"

print(f"[*] Interface: {IFACE}")
print("[*] Monitoring DNS, TCP SYN, and HTTP traffic...\n")

# ==================================================
# Detection Parameters (TUNED & SAFE)
# ==================================================
WINDOW = 10                # seconds
DNS_THRESHOLD = 10         # DNS queries / window
SYN_THRESHOLD = 20         # SYN packets / window
HTTP_THRESHOLD = 5         # HTTP packets / window

dns_activity = defaultdict(deque)
syn_activity = defaultdict(deque)
http_activity = defaultdict(deque)

running = True

# ==================================================
# Utility: Cleanup old timestamps
# ==================================================
def cleanup(queue, now):
    while queue and now - queue[0] > WINDOW:
        queue.popleft()

# ==================================================
# Packet Processing Logic
# ==================================================
def process_packet(pkt):
    now = time.time()

    if IP not in pkt:
        return

    src_ip = pkt[IP].src

    # ---------------- DNS Detection ----------------
    if pkt.haslayer(DNS) and pkt.haslayer(UDP) and pkt[UDP].dport == 53:
        dns_activity[src_ip].append(now)
        cleanup(dns_activity[src_ip], now)

        if len(dns_activity[src_ip]) == DNS_THRESHOLD:
            print(f"[ALERT][DNS] Suspicious DNS burst from {src_ip}")

    # ---------------- TCP SYN Detection ----------------
    if pkt.haslayer(TCP):
        flags = pkt[TCP].flags

        # SYN packet without ACK
        if flags == 0x02:
            syn_activity[src_ip].append(now)
            cleanup(syn_activity[src_ip], now)

            if len(syn_activity[src_ip]) == SYN_THRESHOLD:
                print(f"[ALERT][SYN] Possible SYN flood behavior from {src_ip}")

        # ---------------- HTTP Beacon Detection ----------------
        if pkt[TCP].sport == 80 or pkt[TCP].dport == 80:
            http_activity[src_ip].append(now)
            cleanup(http_activity[src_ip], now)

            if len(http_activity[src_ip]) == HTTP_THRESHOLD:
                print(f"[INFO][HTTP] Repeated HTTP communication from {src_ip}")

# ==================================================
# Heartbeat Thread (prevents “stuck” appearance)
# ==================================================
def heartbeat():
    while running:
        print("[*] Detector running... waiting for live traffic")
        time.sleep(10)

# ==================================================
# Graceful Shutdown
# ==================================================
def shutdown(sig, frame):
    global running
    running = False
    print("\n[*] Shutting down detector safely")
    sys.exit(0)

signal.signal(signal.SIGINT, shutdown)

# ==================================================
# Start Background Thread
# ==================================================
threading.Thread(target=heartbeat, daemon=True).start()

# ==================================================
# Start Packet Sniffing (Blocking)
# ==================================================
try:
    sniff(
        iface=IFACE,
        prn=process_packet,
        store=False
    )
except PermissionError:
    print("[!] Insufficient permissions to open raw socket (need root).")
    pcap_path = "live_traffic.pcap"
    if os.path.exists(pcap_path):
        print(f"[*] Falling back to processing pcap file: {pcap_path}")
        try:
            pkts = rdpcap(pcap_path)
            for pkt in pkts:
                process_packet(pkt)
            print("[*] Finished processing pcap file. Exiting.")
        except Exception as e:
            print(f"[!] Failed to read pcap: {e}")
            sys.exit(1)
    else:
        print(f"[!] No fallback pcap found at {pcap_path}. Run with sudo to capture live traffic.")
        sys.exit(1)

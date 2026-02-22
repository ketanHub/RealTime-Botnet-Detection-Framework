#!/usr/bin/env python3

import argparse
import os
from scapy.all import sniff, IP, TCP, UDP, DNS, rdpcap, get_if_list
from collections import defaultdict, deque
import time
import threading
import signal
import sys

print("\n[*] Starting Live Botnet Detection Engine")

# --------------------------------------------------
# CLI: allow choosing interface and duration
# --------------------------------------------------
parser = argparse.ArgumentParser(prog="live_detect.py")
parser.add_argument("--iface", help="interface to sniff (default: pick 'any' if available, else non-loopback)", default=None)
parser.add_argument("--verbose", help="print packet summaries for first packets", action="store_true")
parser.add_argument("--duration", help="capture duration in seconds (0 = run forever)", type=int, default=0)
args = parser.parse_args()

# list available interfaces
ifaces = get_if_list()
print(f"[*] Available interfaces: {', '.join(ifaces)}")

# choose interface: CLI -> any -> non-loopback -> first
IFACE = args.iface
if not IFACE:
    if "any" in ifaces:
        IFACE = "any"
    else:
        non_loop = [i for i in ifaces if i and i != "lo"]
        if non_loop:
            IFACE = non_loop[0]
        else:
            IFACE = ifaces[0] if ifaces else "eth0"

print(f"[*] Interface: {IFACE}")
print("[*] Monitoring HTTP, DNS, and SYN behavior...\n")

# --------------------------------------------------
# Detection parameters
# --------------------------------------------------
DNS_THRESHOLD = 10          # queries per window
SYN_THRESHOLD = 20          # SYN packets per window
WINDOW = 10                # seconds

dns_activity = defaultdict(deque)
syn_activity = defaultdict(deque)
http_activity = defaultdict(deque)

running = True
packet_count = 0

# --------------------------------------------------
# Packet Processor
# --------------------------------------------------
def process_packet(pkt):
    now = time.time()

    if IP not in pkt:
        return

    src = pkt[IP].src

    global packet_count
    packet_count += 1
    # print a short progress every 50 packets
    if packet_count % 50 == 0:
        print(f"[*] Captured {packet_count} packets so far")
    # verbose: print first 10 packet summaries or when verbose flag set
    if packet_count <= 10 or args.verbose:
        try:
            print(f"[PKT] {pkt.summary()}")
        except Exception:
            pass

    # ---------------- DNS Detection ----------------
    if pkt.haslayer(DNS) and pkt.haslayer(UDP) and pkt[UDP].dport == 53:
        dns_activity[src].append(now)
        cleanup(dns_activity[src], now)

        if len(dns_activity[src]) >= DNS_THRESHOLD:
            print(f"[ALERT][DNS] Possible botnet DNS burst from {src}")

    # ---------------- SYN Flood Detection ----------------
    if pkt.haslayer(TCP):
        flags = pkt[TCP].flags

        # SYN packet (no ACK)
        if flags == 0x02:
            syn_activity[src].append(now)
            cleanup(syn_activity[src], now)

            if len(syn_activity[src]) >= SYN_THRESHOLD:
                print(f"[ALERT][SYN] Possible SYN flood from {src}")

        # ---------------- HTTP Beacon Detection ----------------
        if pkt[TCP].dport == 80 or pkt[TCP].sport == 80:
            http_activity[src].append(now)
            cleanup(http_activity[src], now)

            if len(http_activity[src]) >= 5:
                print(f"[INFO][HTTP] Repeated HTTP activity from {src}")

# --------------------------------------------------
# Cleanup old timestamps
# --------------------------------------------------
def cleanup(queue, current_time):
    while queue and current_time - queue[0] > WINDOW:
        queue.popleft()

# --------------------------------------------------
# Heartbeat Thread (prevents “stuck” look)
# --------------------------------------------------
def heartbeat():
    while running:
        print("[*] Detector running... waiting for traffic")
        time.sleep(10)

# --------------------------------------------------
# Graceful Exit
# --------------------------------------------------
def shutdown(sig, frame):
    global running
    running = False
    print("\n[*] Shutting down detector safely")
    sys.exit(0)

signal.signal(signal.SIGINT, shutdown)

# --------------------------------------------------
# Start Threads
# --------------------------------------------------
threading.Thread(target=heartbeat, daemon=True).start()

# --------------------------------------------------
# Start Sniffing (BLOCKING)
# --------------------------------------------------
try:
    sniff_kwargs = dict(iface=IFACE, prn=process_packet, store=False)
    if args.duration and args.duration > 0:
        sniff_kwargs["timeout"] = args.duration

    sniff(**sniff_kwargs)
except PermissionError:
    print("[!] Insufficient permissions to open raw socket (need root).")
    pcap_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "live_traffic.pcap")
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

import subprocess
from pathlib import Path
import argparse

OUTPUT = Path("data/live_packets.csv")

FIELDS = [
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "frame.len",
    "ip.proto"
]

def start_capture(interface="eth0", packet_count=500):
    OUTPUT.parent.mkdir(exist_ok=True)

    cmd = ["tshark", "-i", interface, "-c", str(packet_count), "-T", "fields"]
    for f in FIELDS:
        cmd += ["-e", f]

    cmd += ["-E", "separator=,"]

    print(f"[*] Starting capture on interface '{interface}' for {packet_count} packets...")
    try:
        with open(OUTPUT, "w") as f:
            subprocess.run(cmd, stdout=f, check=True)
    except subprocess.CalledProcessError as e:
        print(f"[!] Error during capture: {e}")
        return

    print(f"[+] Packets saved to {OUTPUT}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", "-i", default="eth0", help="Network interface to capture on")
    parser.add_argument("--count", "-c", type=int, default=500, help="Number of packets to capture")

    args = parser.parse_args()
    start_capture(args.interface, args.count)

#!/usr/bin/env python3
"""
Safe demo traffic generator for local testing.

This script generates benign traffic (HTTP requests and DNS lookups)
from the local host to create detectable patterns for the detector.

Do NOT use this to attack other systems. Only target localhost or systems
you own and control.
"""
import argparse
import socket
import time
import requests


def dns_burst(hostname: str, count: int, delay: float):
    for i in range(count):
        try:
            socket.gethostbyname(hostname)
        except Exception:
            pass
        time.sleep(delay)


def http_burst(url: str, count: int, delay: float):
    for i in range(count):
        try:
            requests.get(url, timeout=2)
        except Exception:
            pass
        time.sleep(delay)


def main():
    parser = argparse.ArgumentParser(description="Generate demo traffic")
    parser.add_argument("--dns-host", default="example.com", help="hostname to resolve repeatedly")
    parser.add_argument("--http-url", default="http://example.com/", help="URL to request repeatedly")
    parser.add_argument("--dns-count", type=int, default=20)
    parser.add_argument("--http-count", type=int, default=20)
    parser.add_argument("--delay", type=float, default=0.2, help="delay between requests (s)")
    args = parser.parse_args()

    print(f"[*] Starting demo traffic: DNS {args.dns_count} -> {args.dns_host}, HTTP {args.http_count} -> {args.http_url}")

    dns_burst(args.dns_host, args.dns_count, args.delay)
    http_burst(args.http_url, args.http_count, args.delay)

    print("[*] Demo traffic finished")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
threat_check.py - Self-contained cloud + threat detection

- Cloud detection (AWS, Google, Azure, Non-cloud)
- Local feeds: Spamhaus DROP, TOR exit
- Single IP or bulk file mode
- Outputs JSON
- No external API or ip2cloud dependency
"""

import os
import json
import time
import ipaddress
import requests
import argparse
from typing import Dict, Any, List

# Config & cache paths
CONFIG_DIR = os.path.expanduser("~/.config/ip2cloud")
FEEDS_DIR = os.path.join(CONFIG_DIR, "feeds")
CACHE_FILE = os.path.join(FEEDS_DIR, "feeds_cache.json")
os.makedirs(FEEDS_DIR, exist_ok=True)

# Feed URLs
SPAMHAUS_DROP_URL = "https://www.spamhaus.org/drop/drop.txt"
TOR_EXIT_LIST_URL = "https://www.dan.me.uk/torlist/?exit"

# Cloud IP JSON URLs
AWS_IP_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GOOGLE_IP_URL = "https://www.gstatic.com/ipranges/cloud.json"
# Azure URL is complicated, skip for demo (you can add later)

# -------------------- Helper functions --------------------
def download_text(url: str) -> str:
    try:
        r = requests.get(url, timeout=20)
        if r.status_code == 200:
            return r.text
    except Exception:
        pass
    return ""

def parse_ip_list_from_text(text: str) -> List[str]:
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        if any(ch.isdigit() for ch in line) and ('.' in line or ':' in line):
            token = line.split()[0].strip().strip(',')
            lines.append(token)
    return lines

def update_feeds(force: bool = False) -> Dict[str, Any]:
    now = time.time()
    cache: Dict[str, Any] = {}
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, "r", encoding="utf-8") as f:
                cache = json.load(f)
        except Exception:
            cache = {}

    last_update = cache.get("_last_update", 0)
    if not force and (now - last_update) < (12*3600):
        return cache

    results: Dict[str, Any] = {}
    # Spamhaus
    spam_txt = download_text(SPAMHAUS_DROP_URL)
    results["spamhaus_drop"] = parse_ip_list_from_text(spam_txt) if spam_txt else cache.get("spamhaus_drop", [])
    # TOR exit
    tor_txt = download_text(TOR_EXIT_LIST_URL)
    results["tor_exit"] = parse_ip_list_from_text(tor_txt) if tor_txt else cache.get("tor_exit", [])

    results["_last_update"] = now
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    return results

def load_cached_feeds() -> Dict[str, Any]:
    if not os.path.exists(CACHE_FILE):
        return update_feeds(force=True)
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return update_feeds(force=True)

# -------------------- Cloud detection --------------------
def load_cloud_ranges() -> Dict[str, List[str]]:
    cloud_ranges: Dict[str, List[str]] = {"AWS": [], "Google": [], "Azure": []}

    # AWS
    aws_txt = download_text(AWS_IP_URL)
    try:
        aws_json = json.loads(aws_txt)
        for p in aws_json.get("prefixes", []):
            cloud_ranges["AWS"].append(p.get("ip_prefix"))
    except Exception:
        pass

    # Google
    google_txt = download_text(GOOGLE_IP_URL)
    try:
        google_json = json.loads(google_txt)
        for p in google_json.get("prefixes", []):
            ip = p.get("ipv4Prefix") or p.get("ipv6Prefix")
            if ip:
                cloud_ranges["Google"].append(ip)
    except Exception:
        pass

    # Azure: leave empty for now
    return cloud_ranges

def detect_cloud(ip: str, cloud_ranges: Dict[str, List[str]]) -> str:
    for provider, ranges in cloud_ranges.items():
        for cidr in ranges:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if ipaddress.ip_address(ip) in net:
                    return provider
            except Exception:
                continue
    return "Non-cloud"

# -------------------- Threat scoring --------------------
def ip_in_any_network(ip: str, networks: List[str]) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip)
    except Exception:
        return False
    for net in networks:
        try:
            if '/' in net:
                net_obj = ipaddress.ip_network(net, strict=False)
                if ip_obj in net_obj:
                    return True
            else:
                if ip_obj == ipaddress.ip_address(net):
                    return True
        except Exception:
            continue
    return False

def compute_risk_score(local_flags: Dict[str, bool]) -> int:
    score = 0
    if local_flags.get("spamhaus_drop"):
        score += 30
    if local_flags.get("tor_exit"):
        score += 20
    return min(100, score)

def check_ip(ip: str, feeds_cache: Dict[str, Any], cloud_ranges: Dict[str, List[str]]) -> Dict[str, Any]:
    result = {"ip": ip, "cloud": "Unknown", "local_flags": {}, "risk_score": 0, "status": "Unknown"}
    result["cloud"] = detect_cloud(ip, cloud_ranges)
    result["local_flags"]["spamhaus_drop"] = ip_in_any_network(ip, feeds_cache.get("spamhaus_drop", []))
    result["local_flags"]["tor_exit"] = ip_in_any_network(ip, feeds_cache.get("tor_exit", []))
    result["risk_score"] = compute_risk_score(result["local_flags"])
    if result["risk_score"] >= 50:
        result["status"] = "Malicious"
    elif result["risk_score"] >= 20:
        result["status"] = "Suspicious"
    else:
        result["status"] = "Clean"
    return result

def bulk_check(ips: List[str], feeds_cache: Dict[str, Any], cloud_ranges: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    results = []
    for ip in ips:
        ip = ip.strip()
        if not ip:
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        results.append(check_ip(ip, feeds_cache, cloud_ranges))
    return results

# -------------------- Main --------------------
def main():
    parser = argparse.ArgumentParser(description="Threat Intelligence IP checker")
    parser.add_argument("-u", "--update-feeds", action="store_true", help="Download/refresh local feeds now")
    parser.add_argument("-i", "--ip", help="Single IP")
    parser.add_argument("-f", "--file", help="File with list of IPs (one per line)")
    args = parser.parse_args()

    feeds_cache = update_feeds() if args.update_feeds else load_cached_feeds()
    cloud_ranges = load_cloud_ranges()

    results = []
    if args.ip:
        results = [check_ip(args.ip, feeds_cache, cloud_ranges)]
    elif args.file:
        try:
            with open(args.file, "r") as f:
                ips = [l.strip() for l in f if l.strip()]
            results = bulk_check(ips, feeds_cache, cloud_ranges)
        except FileNotFoundError:
            print("File not found:", args.file)
            return
    else:
        parser.print_help()
        return

    print(json.dumps(results, indent=2))

if __name__ == "__main__":
    main()

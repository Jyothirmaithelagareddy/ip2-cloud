#!/usr/bin/env python3

import json
import ipaddress
import sys
from tqdm import tqdm
from intervaltree import Interval, IntervalTree
import argparse
import os
import requests

# =========================
# CONFIG
# =========================
CONFIG_DIR = os.path.join(os.path.dirname(__file__), "config")
os.makedirs(CONFIG_DIR, exist_ok=True)  # auto-create folder

CLOUD_JSON = os.path.join(CONFIG_DIR, "cloud_data.json")

AWS_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GCP_URL = "https://www.gstatic.com/ipranges/cloud.json"
AZURE_URL = "https://www.microsoft.com/en-us/download/confirmation.aspx?id=56519"  # official Azure Service Tags URL
ORACLE_URL = "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"

# =========================
# FETCH CLOUD DATA
# =========================
def fetch_aws():
    try:
        resp = requests.get(AWS_URL).json()
        return [{"cidr": p["ip_prefix"], "region": p.get("region", "")} for p in resp.get("prefixes", [])]
    except Exception as e:
        print("Failed to fetch AWS ranges:", e)
        return []

def fetch_gcp():
    try:
        resp = requests.get(GCP_URL).json()
        gcp_ranges = []
        for p in resp.get("prefixes", []):
            cidr = p.get("ipv4Prefix") or p.get("ipv6Prefix")
            if cidr:
                gcp_ranges.append({"cidr": cidr, "region": p.get("scope", "")})
        return gcp_ranges
    except Exception as e:
        print("Failed to fetch GCP ranges:", e)
        return []

def fetch_azure():
    try:
        resp = requests.get(AZURE_URL).json()
        azure_ranges = []
        for v in resp.get("values", []):
            props = v.get("properties", {})
            region = props.get("region", "")
            for cidr in props.get("addressPrefixes", []):
                azure_ranges.append({"cidr": cidr, "region": region})
        return azure_ranges
    except Exception as e:
        print("Failed to fetch Azure ranges:", e)
        return []

def fetch_oracle():
    try:
        resp = requests.get(ORACLE_URL).json()
        oracle_ranges = []
        for region in resp.get("regions", []):
            for cidr in region.get("cidrs", []):
                oracle_ranges.append({"cidr": cidr.get("cidr"), "region": region.get("region", "")})
        return oracle_ranges
    except Exception as e:
        print("Failed to fetch Oracle ranges:", e)
        return []

def update_cloud_data():
    cloud_data = {
        "aws": fetch_aws(),
        "google": fetch_gcp(),
        "azure": fetch_azure(),
        "oracle": fetch_oracle()
    }
    with open(CLOUD_JSON, "w") as f:
        json.dump(cloud_data, f, indent=4)
    print("Cloud data updated:", {k: len(v) for k, v in cloud_data.items()})
    return cloud_data

# =========================
# INTERVAL TREE
# =========================
def build_interval_tree(cloud_data):
    interval_tree = IntervalTree()
    for cloud, ip_ranges in cloud_data.items():
        for entry in ip_ranges:
            try:
                ip_range = entry["cidr"]
                region = entry.get("region", "")
                ip_network = ipaddress.ip_network(ip_range, strict=False)
                start_ip, end_ip = int(ip_network.network_address), int(ip_network.broadcast_address)
                interval_tree.add(Interval(start_ip, end_ip, {"provider": cloud.capitalize(), "cidr": ip_range, "region": region}))
            except ValueError:
                continue
    return interval_tree

def find_cloud(ip, interval_tree):
    try:
        ip_int = int(ipaddress.ip_address(ip))
    except ValueError:
        return {"ip": ip, "provider": None, "type": "invalid-ip"}
    intervals = interval_tree[ip_int]
    for interval in intervals:
        if interval.data:
            data = interval.data
            return {"ip": ip, "provider": data["provider"], "cidr": data["cidr"], "region": data["region"], "type": "cloud"}
    return {"ip": ip, "provider": None, "type": "non-cloud"}

# =========================
# MAIN
# =========================
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check IP addresses against cloud providers.")
    parser.add_argument("-j", "--json", action="store_true", help="Print output in JSON format.")
    parser.add_argument("--update", action="store_true", help="Update cloud_data.json from online sources.")
    args = parser.parse_args()

    # Update cloud data if requested or missing
    if args.update or not os.path.exists(CLOUD_JSON):
        cloud_data = update_cloud_data()
    else:
        with open(CLOUD_JSON, "r") as f:
            cloud_data = json.load(f)

    interval_tree = build_interval_tree(cloud_data)

    # Read IPs from stdin
    ips_to_check = [line.strip() for line in sys.stdin if line.strip()]

    if args.json:
        results = [find_cloud(ip, interval_tree) for ip in ips_to_check]
        print(json.dumps(results, indent=4))
    else:
        with tqdm(total=len(ips_to_check), desc="Checking IPs", unit="IP", leave=False) as pbar:
            for ip in ips_to_check:
                result = find_cloud(ip, interval_tree)
                if result["type"] == "cloud":
                    tqdm.write(f"[{result['provider']}] {ip} ({result['cidr']})")
                elif result["type"] == "non-cloud":
                    tqdm.write(f"[Non-cloud] {ip}")
                else:
                    tqdm.write(f"[Invalid IP] {ip}")
                pbar.update(1)

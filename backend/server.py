#!/usr/bin/env python3
"""
Flask API wrapper for IP2Cloud + Threat Intelligence
"""

import os
import json
import ipaddress
import requests
from flask import Flask, request, jsonify
from flask_cors import CORS
from intervaltree import Interval, IntervalTree

# ------------------ APP INIT ------------------

APP = Flask(__name__)
CORS(APP)

# ------------------ CLOUD HELPERS ------------------

def find_cloud_data_file():
    return os.path.join(
        os.path.dirname(__file__),
        "ip2cloud-main",
        "config",
        "cloud_data.json"
    )

def load_cloud_data(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def build_interval_tree(cloud_data):
    tree = IntervalTree()
    for provider, entries in cloud_data.items():
        for entry in entries:
            cidr = entry.get("cidr") if isinstance(entry, dict) else entry
            if not cidr:
                continue
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                start = int(net.network_address)
                end = int(net.broadcast_address)
                tree.add(Interval(start, end, {
                    "provider": provider,
                    "cidr": cidr
                }))
            except Exception:
                continue
    return tree

def lookup_ip(ip, tree):
    try:
        ip_int = int(ipaddress.ip_address(ip))
    except Exception:
        return {"ip": ip, "cloud": None, "cidr": None}

    matches = tree[ip_int]
    for match in matches:
        return {
            "ip": ip,
            "cloud": match.data.get("provider"),
            "cidr": match.data.get("cidr")
        }

    return {"ip": ip, "cloud": None, "cidr": None}

# ------------------ IP CLASSIFICATION ------------------

def classify_ip(ip):
    try:
        ip_obj = ipaddress.ip_address(ip)

        if ip_obj.is_loopback:
            return "LOOPBACK"
        if ip_obj.is_private:
            return "PRIVATE"
        if ip_obj.is_multicast:
            return "MULTICAST"
        if ip_obj.is_link_local:
            return "LINK-LOCAL"
        if ip_obj.is_reserved:
            return "RESERVED"
        if ip_obj.is_global:
            return "PUBLIC"

        return "UNKNOWN"

    except ValueError:
        return "INVALID"

# ------------------ THREAT FEEDS ------------------

SPAMHAUS_URL = "https://www.spamhaus.org/drop/drop.txt"
TOR_EXIT_URL = "https://check.torproject.org/torbulkexitlist"

SPAMHAUS_NETWORKS = []
TOR_EXIT_IPS = set()

def load_spamhaus():
    global SPAMHAUS_NETWORKS
    try:
        response = requests.get(SPAMHAUS_URL, timeout=10)
        lines = response.text.splitlines()
        networks = []
        for line in lines:
            if line and not line.startswith(";"):
                cidr = line.split(";")[0].strip()
                networks.append(ipaddress.ip_network(cidr))
        SPAMHAUS_NETWORKS = networks
        print(f"Loaded {len(networks)} Spamhaus ranges")
    except Exception as e:
        print("Failed to load Spamhaus:", e)

def load_tor_exits():
    global TOR_EXIT_IPS
    try:
        response = requests.get(TOR_EXIT_URL, timeout=10)
        TOR_EXIT_IPS = set(response.text.splitlines())
        print(f"Loaded {len(TOR_EXIT_IPS)} TOR exit IPs")
    except Exception as e:
        print("Failed to load TOR exits:", e)

# ------------------ LOAD DATA ON STARTUP ------------------

cloud_file = find_cloud_data_file()
if not os.path.exists(cloud_file):
    raise FileNotFoundError("cloud_data.json not found. Run ip2cloud.py --update first.")

cloud_data = load_cloud_data(cloud_file)
TREE = build_interval_tree(cloud_data)

load_spamhaus()
load_tor_exits()

# ------------------ API ROUTE ------------------

@APP.route("/api/check", methods=["POST"])
def api_check():
    body = request.get_json(silent=True) or {}
    ips = body.get("ips", [])

    if not isinstance(ips, list):
        return jsonify({"error": "expected { ips: [...] }"}), 400

    results = []

    for ip in ips:
        try:
            ip_obj = ipaddress.ip_address(ip)
            ip_version = f"IPv{ip_obj.version}"
        except ValueError:
            results.append({
                "ip": ip,
                "status": "INVALID"
            })
            continue

        # Cloud Detection
        r = lookup_ip(ip, TREE)
        cloud = r["cloud"] if r["cloud"] else "Non-cloud"
        cidr = r["cidr"] if r["cidr"] else "N/A"

        # IP Type
        ip_type = classify_ip(ip)

        # Threat Detection
        ip_in_spamhaus = any(ip_obj in net for net in SPAMHAUS_NETWORKS)
        ip_in_tor = ip in TOR_EXIT_IPS

        # Risk Logic
        risk_score = 0
        status = "CLEAN"

        if ip_type != "PUBLIC":
            status = ip_type
        else:
            if ip_in_spamhaus:
                risk_score = 90
                status = "MALICIOUS"
            elif ip_in_tor:
                risk_score = 60
                status = "SUSPICIOUS"
            elif cloud != "Non-cloud":
                risk_score = 10
                status = "SUSPICIOUS"

        results.append({
            "ip": ip,
            "cloud": cloud,
            "cidr": cidr,
            "ip_version": ip_version,
            "ip_type": ip_type,
            "risk_score": risk_score,
            "status": status,
            "threat_flags": {
                "spamhaus": ip_in_spamhaus,
                "tor_exit": ip_in_tor
            }
        })

    return jsonify(results)

# ------------------ RUN SERVER ------------------

if __name__ == "__main__":
    APP.run(host="127.0.0.1", port=5000, debug=True)

#!/usr/bin/env python3
import json
import os
from server import find_cloud_data_file, load_cloud_data, build_interval_tree, lookup_ip

def main():
    data_file = find_cloud_data_file()
    if not data_file:
        print("cloud_data.json not found")
        return
    cloud_data = load_cloud_data(data_file)
    tree = build_interval_tree(cloud_data)
    ips = ['13.35.0.1','20.42.0.10','34.80.0.1','8.8.8.8','192.168.1.10']
    for ip in ips:
        print(lookup_ip(ip, tree))

if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""
Intrusion Detection System (IDS) - Network Security Monitor
Run with: python run.py [--web-only] [--ids-only]
"""

import argparse
import sys
import logging
from datetime import datetime
import time
from collections import defaultdict
from scapy.all import IP, TCP

logging.basicConfig(filename="alerts.log", level=logging.INFO, format='%(asctime)s - %(message)s')

connection_tracker = defaultdict(list)
alerts = []

def check_port_scan(ip, port):
    now = time.time()
    connection_tracker[ip].append((port, now))
    connection_tracker[ip] = [(p, t) for p, t in connection_tracker[ip] if now - t <= 10]
    if len(set(p for p, _ in connection_tracker[ip])) > 10:
        return True
    return False

def process_packet(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        ip = packet[IP].src
        port = packet[TCP].dport
        if check_port_scan(ip, port):
            alert_msg = f"Possible Port Scan Detected from {ip}"
            print(f"[ALERT] {alert_msg}")
            logging.info(alert_msg)
            alerts.append({
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'alert': alert_msg
            })

def start_ids():
    from scapy.all import sniff
    print("IDS: Monitoring network traffic... Press Ctrl+C to stop.")
    try:
        sniff(filter="tcp", prn=process_packet, store=0)
    except KeyboardInterrupt:
        print("\nIDS: Stopped.")

def start_web():
    from flask import Flask, render_template, jsonify
    
    app = Flask(__name__, template_folder='web/templates', static_folder='web/static')
    
    @app.route('/')
    def index():
        return render_template('index.html')
    
    @app.route('/alerts')
    def get_alerts():
        return jsonify(alerts)
    
    print("Web Dashboard: Starting server at http://127.0.0.1:5000")
    app.run(debug=True, use_reloader=False)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='IDS Network Monitor')
    parser.add_argument('--web-only', action='store_true', help='Run only web dashboard')
    parser.add_argument('--ids-only', action='store_true', help='Run only IDS monitor')
    args = parser.parse_args()
    
    if args.web_only:
        start_web()
    elif args.ids_only:
        start_ids()
    else:
        import threading
        ids_thread = threading.Thread(target=start_ids)
        ids_thread.daemon = True
        ids_thread.start()
        start_web()
from flask import Flask, render_template, jsonify
from datetime import datetime
import logging
import time
from collections import defaultdict
from scapy.all import IP, TCP

# Setup Flask App
app = Flask(__name__)

# Setup logger
logging.basicConfig(filename="alerts.log", level=logging.INFO, format='%(asctime)s - %(message)s')

# Global variables for connection tracking
connection_tracker = defaultdict(list)
alerts = []

def check_port_scan(ip, port):
    now = time.time()
    connection_tracker[ip].append((port, now))

    # Keep only recent entries (last 10 seconds)
    connection_tracker[ip] = [(p, t) for p, t in connection_tracker[ip] if now - t <= 10]

    # Alert if >10 unique ports targeted in 10 seconds
    if len(set(p for p, _ in connection_tracker[ip])) > 10:
        return True
    return False

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/alerts')
def get_alerts():
    # Return the current list of alerts as a JSON response
    return jsonify(alerts)

# Function to log port scan alerts and store them for real-time display
def process_packet(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        ip = packet[IP].src
        port = packet[TCP].dport  # Destination port

        if check_port_scan(ip, port):
            alert_msg = f"⚠️ Possible Port Scan Detected from {ip} on port {port}"
            print(alert_msg)
            logging.info(alert_msg)
            
            # Add the alert to the list
            alerts.append({
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'alert': alert_msg
            })

# Running Sniffer in the background
def sniff_packets():
    from scapy.all import sniff, IP, TCP
    sniff(filter="tcp", prn=process_packet, store=0)

if __name__ == '__main__':
    # Start packet sniffing in the background
    import threading
    sniff_thread = threading.Thread(target=sniff_packets)
    sniff_thread.daemon = True
    sniff_thread.start()

    # Start the Flask app
    app.run(debug=True, use_reloader=False)

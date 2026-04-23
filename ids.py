from scapy.all import sniff, IP, TCP
from datetime import datetime
from rules import check_port_scan
import logging

# Setup logger
logging.basicConfig(filename="alerts.log", level=logging.INFO, format='%(asctime)s - %(message)s')

print("🔍 IDS Running... Press Ctrl+C to stop.")

def process_packet(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        ip = packet[IP].src
        port = packet[TCP].dport  # Destination port

        if check_port_scan(ip, port):
            alert_msg = f"⚠️ Possible Port Scan Detected from {ip}"
            print(alert_msg)
            logging.info(alert_msg)

try:
    sniff(filter="tcp", prn=process_packet, store=0)
except KeyboardInterrupt:
    print("🔴 Stopped.")

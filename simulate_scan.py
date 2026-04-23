from scapy.all import IP, TCP, send
import random

target_ip = "127.0.0.1"

print("Simulating port scan attack...")

for port in range(20, 60):
    packet = IP(dst=target_ip)/TCP(dport=port, flags='S')
    send(packet, verbose=0)

print("Port scan simulation complete - sent 40 TCP SYN packets")
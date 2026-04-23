import time
from collections import defaultdict

connection_tracker = defaultdict(list)

def check_port_scan(ip, port):
    now = time.time()
    connection_tracker[ip].append((port, now))

    # Keep only recent entries (last 10 seconds)
    connection_tracker[ip] = [(p, t) for p, t in connection_tracker[ip] if now - t <= 10]

    # Alert if >10 unique ports targeted in 10 seconds
    if len(set(p for p, _ in connection_tracker[ip])) > 10:
        return True
    return False

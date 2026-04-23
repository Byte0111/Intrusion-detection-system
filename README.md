# Intrusion Detection System (IDS) - Network Security Monitor

A lightweight Intrusion Detection System with a real-time web dashboard. It sniffs network traffic to detect possible port scans and displays alerts on a web interface.

## Prerequisites

- Python 3.x
- [Npcap](https://npcap.com/) or WinPcap (required by Scapy on Windows for packet sniffing)
- Administrator/Root privileges (required to sniff network traffic)

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/Byte0111/Intrusion-detection-system.git
   cd Intrusion-detection-system
   ```

2. Install the required Python packages:
   ```bash
   pip install -r requirements.txt
   ```
   *(Note: The main dependencies are `scapy` and `flask`)*

## Usage

The application consists of a network sniffer and a web dashboard. You can run them together or separately.

### Run both IDS and Web Dashboard (Default)

Open an Administrator command prompt or terminal and run:
```bash
python run.py
```
The web dashboard will be available at [http://127.0.0.1:5000](http://127.0.0.1:5000).

### Run Only the Web Dashboard

```bash
python run.py --web-only
```

### Run Only the IDS Monitor

```bash
python run.py --ids-only
```

## Testing the IDS

To test if the IDS is properly detecting port scans, you can use the provided simulation script.

1. Keep the IDS running in one terminal (`python run.py`).
2. Open a **new** terminal.
3. Run the scan simulator:
   ```bash
   python simulate_scan.py
   ```
4. Check the terminal running the IDS or the web dashboard to see the port scan alerts!

## Files Overview
- `run.py`: The main entry point to start the IDS and the web dashboard.
- `ids.py`: The standalone IDS packet sniffing script.
- `rules.py`: Contains the logic for detecting port scans.
- `simulate_scan.py`: A script to generate fake SYN packets to test the system.
- `web/`: Contains the Flask application, templates, and static assets for the dashboard.

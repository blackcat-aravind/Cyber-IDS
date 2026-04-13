# 🛡️ Real-Time Network Intrusion Detection & Global Cyber Attack Visualization System

A Python-based cybersecurity monitoring tool that captures live network packets,
detects suspicious activities (port scanning, traffic floods, brute force),
and visualizes attacks in real time on an interactive SOC-style dashboard
— including a **global cyber attack map**.

---

## 📁 Project Structure

```
cyber_ids_project/
├── packet_sniffer.py       — Live packet capture (Scapy)
├── intrusion_detector.py   — Rule-based IDS engine
├── alert_manager.py        — Alert formatting, stats, de-duplication
├── geo_locator.py          — IP geolocation (ip-api.com)
├── attack_simulator.py     — Simulate port scan / flood / brute force
├── dashboard.py            — Streamlit real-time SOC dashboard
├── logs.csv                — Raw packet log (auto-generated)
├── attack_log.csv          — Attack alert log (auto-generated)
├── requirements.txt        — Python dependencies
└── README.md               — This file
```

---

## 🚀 Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

> **Windows users:** Install [Npcap](https://npcap.com/) for Scapy live packet capture.  
> **Linux/macOS users:** Run with `sudo` or grant `CAP_NET_RAW` capability.

### 2. Launch the Dashboard

```bash
streamlit run dashboard.py
```

Open [http://localhost:8501](http://localhost:8501) in your browser.

> **No admin rights?** Toggle **Demo Mode** in the sidebar — it injects synthetic
> traffic so every dashboard panel works without live capture.

### 3. Run the Packet Sniffer (standalone)

```bash
# Requires admin/root + Npcap (Windows) or sudo (Linux/macOS)
python packet_sniffer.py
```

### 4. Run the Attack Simulator

```bash
python attack_simulator.py            # all three attacks
python attack_simulator.py --scan     # port scan only
python attack_simulator.py --flood    # packet flood only
python attack_simulator.py --brute    # SSH brute force only
```

---

## 🔍 Module Overview

### `packet_sniffer.py`
Captures live IP packets using **Scapy** and stores them in a thread-safe ring
buffer. Supports BPF filters and multiple NICs. Writes parsed records to
`logs.csv`.

### `intrusion_detector.py`
Rule-based detection engine running in a background thread:

| Rule | Trigger | Severity |
|---|---|---|
| **Port Scan** | ≥ 10 unique ports / 5 s from same IP | High |
| **High Traffic** | ≥ 100 packets/s from same IP | Medium |
| **Repeat Connection** | ≥ 20 hits to same dst IP:Port / 10 s | Medium |

Alerts are stored in an in-memory deque **and** appended to `attack_log.csv`.

### `alert_manager.py`
- Formats alerts into readable text blocks (like SOC alert tickets)
- De-duplicates alerts within a configurable cooldown window
- Provides filtering, severity counts, and top-attacker IP stats

### `geo_locator.py`
- Resolves public IP addresses to country / city / lat / lon using
  [ip-api.com](http://ip-api.com) (free, no API key required)
- Private/reserved IPs (RFC 1918, loopback, etc.) are silently skipped
- Results are **LRU-cached** to stay within the rate limit

### `attack_simulator.py`
Injects synthetic packet records directly into the IDS engine — no real
network traffic is generated. Safe to run on any machine without elevated
privileges.

### `dashboard.py`
Streamlit multi-tab SOC dashboard:

| Tab | Content |
|---|---|
| 📡 **Live Packets** | Scrolling packet table + protocol pie chart |
| 🚨 **Alerts Panel** | Expandable alert cards + top attacker IP table |
| 📋 **Attack Log** | Full log from CSV + download button |
| 🌍 **Cyber Attack Map** | Interactive globe with sized / coloured attack markers |
| 📊 **Traffic Charts** | Traffic timeline, attack-type bar, severity pie, top ports |

---

## ⚙️ Configuration

Thresholds can be tuned at the top of `intrusion_detector.py`:

```python
PORT_SCAN_PORT_THRESHOLD    = 10   # unique ports to trigger
PORT_SCAN_TIME_WINDOW_SEC   = 5    # rolling window (seconds)
HIGH_TRAFFIC_PPS_THRESHOLD  = 100  # packets/sec threshold
REPEAT_CONN_THRESHOLD       = 20   # repeat hits to trigger
```

---

## 📦 requirements.txt

```
scapy
streamlit
pandas
plotly
matplotlib
folium
requests
```

---

## 🛡️ Cybersecurity Concepts Demonstrated

- **Packet sniffing** — passive network traffic analysis
- **Signature/rule-based IDS** — Snort-style rule matching in Python
- **Port scan detection** — rolling-window unique-port counting
- **DDoS / flood detection** — packets-per-second rate analysis
- **Brute force detection** — repeated connection pattern matching
- **Threat intelligence** — IP geolocation for attack attribution
- **SOC dashboard** — real-time single-pane-of-glass monitoring

---

## ⚠️ Legal Disclaimer

This tool is intended **for educational and demonstration purposes only**.
Only run on networks you own or have explicit written permission to monitor.
Unauthorized packet capture is illegal in most jurisdictions.

---

*Built with Python · Scapy · Streamlit · Plotly · ip-api.com*

# Intelligent Network Packet Analyzer with Dynamic Threat Scoring

A lightweight, Python-based tool that captures live network traffic, builds a behavioral profile for every IP address, and assigns each one a dynamic threat score from 0 to 100. Detection combines a rule-based engine with an unsupervised machine learning model (Isolation Forest), and every session ends with forensic-ready reports.


## Overview

Traditional network monitoring tools either depend on static attack signatures (Snort, Suricata) or require manual analysis (Wireshark). This project takes a behavioral approach instead. It watches how each IP address behaves over short time windows, flags unusual patterns, and expresses the risk as a single number that changes over time.

The tool is designed for educational, research, and small-scale network environments where enterprise IDS deployments are impractical.

## Key Features

- **Live packet capture** using Scapy, in rolling 5-second windows
- **Per-IP behavioral profiling** — packet count, destination ports, protocols, services, and domain name (reverse DNS)
- **Dual detection** — five behavioral rules plus an Isolation Forest anomaly model working side by side
- **Dynamic threat scoring** (0–100) with a decay mechanism, so scores fall when suspicious activity stops
- **Event correlation** across windows to identify multi-stage patterns such as `SCAN_THEN_FLOOD` and `SUSTAINED_FLOOD`
- **Forensic reporting** — CSV traffic log, threat score graph, color-coded PDF report, and a SHA-256 secured JSON log
- **Graceful shutdown** — press `Ctrl+C` and all reports are generated automatically

## System Architecture

```
Network Interface
       |
       v
 Packet Capture (Scapy, 5-second windows)
       |
       v
 Baseline + Per-IP Feature Extraction
       |
       +--------------------+
       |                    |
       v                    v
 Rule-Based Engine     Isolation Forest (ML)
       |                    |
       +---------+----------+
                 |
                 v
   Event Correlation + Attack Classification
                 |
                 v
   Dynamic Threat Scoring (with decay)
                 |
                 v
   Reports: CSV | PNG graph | PDF | Forensic JSON
```

## Project Structure

```
Intelligent_Packet_Analyzer/
├── main.py                      # Entry point — runs the full pipeline
├── requirements.txt
├── capture/
│   └── packet_sniffer.py        # Live capture, protocol/port parsing, reverse DNS
├── analysis/
│   ├── baseline.py              # Per-window average rate and protocol baseline
│   ├── feature_extractor.py     # Per-IP behavioral profiles
│   └── ml_anomaly.py            # Isolation Forest anomaly detection
├── detection/
│   ├── threat_rules.py          # Five behavioral detection rules
│   ├── event_correlation.py     # Multi-window attack patterns
│   └── attack_classifier.py     # Final attack label per IP
├── scoring/
│   └── threat_score.py          # Score and confidence update with decay
├── reports/
│   ├── run_context.py           # Creates a timestamped run directory
│   ├── traffic_logger.py        # CSV traffic log
│   ├── graph_generator.py       # Threat score bar chart
│   ├── pdf_report.py            # PDF report
│   ├── forensic_logger.py       # SHA-256 secured JSON log
│   └── report_generator.py      # Final console report
└── logs/                        # One timestamped folder per run
```

## Detection Logic

### Rule-based detection

| Rule | Event | Trigger |
|---|---|---|
| High Packet Rate | `HIGH_PACKET_RATE` | IP sends more than 1.2x the window's average packets per IP |
| Port Scan | `PORT_SCAN` | IP contacts more than 5 uncommon destination ports |
| Protocol Anomaly | `PROTOCOL_ANOMALY` | IP uses a protocol not present in the window baseline |
| Suspicious Port | `SUSPICIOUS_PORT` | Traffic on known malicious ports (4444, 1337, 31337, 6667, 9001, 8888) |
| High Port Variety | `HIGH_PORT_VARIETY` | IP contacts more than 8 unique destination ports |

Common ports (80, 443, 53, 8080, 8443, 22, 21, 25, 110, 143) are excluded from the port scan rule. The host machine's own IP is whitelisted so that it is never flagged.

### Machine learning detection

An Isolation Forest (`contamination = 0.2`) is fitted on every window using three features per IP: packet count, number of unique ports, and number of unique protocols. It is unsupervised, so no labeled training data is needed. An IP flagged as an outlier receives a bonus to its threat score.

### Event correlation

| Pattern | Condition |
|---|---|
| `SCAN_THEN_FLOOD` | Both `PORT_SCAN` and `HIGH_PACKET_RATE` appear in an IP's history |
| `SUSTAINED_FLOOD` | `HIGH_PACKET_RATE` appears in three or more windows |

## Threat Scoring

Every window, each IP's score is first decayed, then new events are added, and the result is capped at 100.

```
score      = score * 0.8        (decay)
confidence = confidence * 0.7

score += points for each detected event
score += 20 if flagged by Isolation Forest
score  = min(score, 100)
```

| Event | Score added | Confidence added |
|---|---|---|
| `HIGH_PACKET_RATE` | +40 | +20 |
| `PORT_SCAN` | +35 | +25 |
| `SUSPICIOUS_PORT` | +45 | +35 |
| `HIGH_PORT_VARIETY` | +20 | +15 |
| `PROTOCOL_ANOMALY` | +15 | +10 |
| Isolation Forest flag | +20 | +20 |

| Score | Level |
|---|---|
| 0 – 30 | Safe |
| 31 – 60 | Suspicious |
| 61 – 100 | Malicious |

Because of the decay factor, an IP that stops misbehaving drifts back toward Safe on its own, so the score reflects current behavior rather than history alone.

## Installation

### Prerequisites

- Python 3.10 or newer (developed on Python 3.13)
- **Windows:** [Npcap](https://npcap.com/) installed (required by Scapy for packet capture)
- **Linux/macOS:** libpcap, and permission to capture packets (root)

### Setup

```bash
# Clone the repository
git clone https://github.com/<your-username>/Intelligent_Packet_Analyzer.git
cd Intelligent_Packet_Analyzer

# Create and activate a virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux / macOS

# Install dependencies
pip install -r requirements.txt
```

`socket`, `csv`, `json`, `hashlib`, `signal`, and `collections` are part of the Python standard library and do not need to be installed.

## Usage

Run from the project root, in a terminal with administrator/root privileges so Scapy can access the network interface:

```bash
python main.py
```

You will see a live update after every 5-second window:

```
[Window Update] 41 packets captured
  192.168.0.1     | Domain: Unknown   | Ports: 50007   | Services: Unknown | Protocol: UDP | Score: 20 | SAFE
  23.48.254.84    | Domain: a23-48-254-84.deploy.static.akamaitechnologies.com | ... | Score: 40 | SUSPICIOUS
```

Press `Ctrl+C` to stop. The tool then generates the graph, PDF report, forensic log, and prints the final threat report to the console.

## Testing the Detection

Normal browsing will mostly produce Safe results. To see Suspicious and Malicious classifications, generate traffic against **your own router** (replace `192.168.0.1` with your gateway IP from `ipconfig`) while `main.py` is running.

Packet flood:

```cmd
ping 192.168.0.1 -n 500 -l 65500
```

Port scan:

```cmd
for /L %i in (1,1,100) do @(telnet 192.168.0.1 %i 2>nul)
```

Opening many websites and streams at the same time also raises the packet rate and port variety of external servers.

## Output Files

Each run creates a folder such as `logs/run_2026-03-24_01-19-01/` containing:

| File | Description |
|---|---|
| `traffic_log.csv` | Every captured packet: time, source/destination IP, protocol, ports, length, domain |
| `threat_scores.png` | Bar chart of the final threat score per IP |
| `threat_report.pdf` | Summary table and a color-coded entry per IP (domain, ports, services, protocols, score, confidence, attack type) |
| `forensic_log.json` | Final state of all IPs with a UTC timestamp and a SHA-256 integrity hash |

## Configuration

| Parameter | Location | Default |
|---|---|---|
| Capture window length | `main.py` (`WINDOW_SIZE`) | 5 seconds |
| Score decay factor | `scoring/threat_score.py` | 0.8 |
| Confidence decay factor | `scoring/threat_score.py` | 0.7 |
| High packet rate multiplier | `detection/threat_rules.py` | 1.2 |
| Port scan threshold | `detection/threat_rules.py` | more than 5 uncommon ports |
| High port variety threshold | `detection/threat_rules.py` | more than 8 ports |
| ML contamination | `analysis/ml_anomaly.py` | 0.2 |

## Screenshots

<img width="533" height="478" alt="image" src="https://github.com/user-attachments/assets/0231d6fb-ec90-4f96-8588-091c9af694c5" />

<img width="265" height="390" alt="image" src="https://github.com/user-attachments/assets/ce3b655a-66e3-46e4-8955-d6422c0f5c15" />

<img width="519" height="398" alt="image" src="https://github.com/user-attachments/assets/5b9d47e0-a27b-47b7-909e-997eb13fff4d" />


## Limitations

- The Isolation Forest is refitted every window and does not persist between sessions
- Analysis uses packet headers only; payloads and encrypted traffic are not inspected
- IPv4 only; IPv6 traffic is not processed
- Passive monitoring: the tool reports threats but does not block them
- Built for small networks; very high traffic volumes may exceed what a Python pipeline can process in real time
- Requires Npcap on Windows


## Author

Disha Saini

GitHub: @dishasaini028

Project Repository: Intelligent Network Packet Analyzer

## Disclaimer

This project is for educational and research purposes. Run it only on networks you own or have explicit permission to monitor, and generate test traffic only against your own devices. The author is not responsible for misuse.

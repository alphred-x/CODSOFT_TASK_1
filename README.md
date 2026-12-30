# Network Packet Analyzer (CODSOFT_TASK_1)

A lightweight, terminal-based Network Packet Analyzer built in Python using **Scapy** and **Rich** for the CodSoft Cyber Security Internship (Task 1).

## Features
- Captures live network traffic across interfaces (`wlan0`, `eth0`, `lo`)
- Extracts **Timestamp**, **Protocol** (`TCP`, `UDP`, `ICMP`), **Source/Destination IPs**, **Ports/Type**, and a sanitized **Payload Preview**
- Supports **BPF filtering** (`-f`), packet count limits (`-c`), and interface selection (`-i`)
- Logs captured packets to a **CSV file** (`-o`)
- Uses `store=False` to prevent memory bloat during long captures

## Setup & Usage
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

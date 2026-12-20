# SNDS - Smart Network Defense System

Graduation project (TM471B) - Arab Open University (AOU)
Omar Ramah Essam - 23513162
Supervisor: Dr. Heba Sherif

SNDS is an intrusion detection system for Windows. It works behind a pfSense
firewall. pfSense allows or blocks the traffic, and SNDS detects and explains
the traffic that reaches the host.

## Features

- Captures live packets with Scapy
- Alert rules in rules.txt (simple Snort style)
- Port scan detection (5 different ports from one source in 10 seconds)
- AI classification with a Random Forest model trained on KDD Cup 1999
- TCP / HTTP stream viewer
- Pop-up and sound alerts, CSV alert log and PCAP saving

## How to run

Ready program: download SNDS_App.zip from the v1.0 release, extract it and
run SNDS.exe as Administrator. Npcap must be installed.
https://github.com/Omarremah22/SNDS-Smart-Network-Defense-System/releases/tag/v1.0

From source:

1. Install Npcap and Wireshark
2. python -m venv venv
3. venv\Scripts\python.exe -m pip install -r Requirements.txt
4. venv\Scripts\python.exe SNDS.py (as Administrator)

## AI model

Four models were trained and compared on the KDD Cup 1999 dataset.
Random Forest was chosen: 99.75% accuracy on the test set, and it trains
in about 2.6 seconds. The training is in ML_Model.ipynb.

## Limitations

- KDD Cup 1999 is an old dataset, so the model makes mistakes on live traffic.
- SNDS only detects. Blocking is done by pfSense.

All tests were done in an isolated VirtualBox lab.

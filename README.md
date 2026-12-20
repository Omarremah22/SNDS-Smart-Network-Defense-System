# SNDS - Smart Network Defense System

Graduation project (TM471B) - Arab Open University (AOU)
Omar Ramah Essam - 23513162 - Supervisor: Dr. Heba Sherif

SNDS is a real-time intrusion detection system for Windows. It works behind a
pfSense firewall: pfSense allows or blocks traffic, and SNDS detects and explains
the traffic that reaches the protected host.

## Features
- Live packet capture with Scapy
- Signature rules in `rules.txt` (simplified Snort format)
- Port-scan detector (5 or more different ports from one source in 10 seconds)
- Random Forest classifier trained on KDD Cup 1999 (99.75% on the test set)
- TCP / HTTP2 stream rebuilding and HTTP object extraction
- Dashboard with pop-up and sound alerts, CSV alert log and PCAP saving

## Files
| File | Description |
|---|---|
| `SNDS.py` | The application |
| `rules.txt` | Alert rules (a line starting with `!` is turned off) |
| `model.pkl` | Trained Random Forest model (18 trees) |
| `scaler.pkl` | MinMax scaler used before the model |
| `fmap.pkl`, `pmap.pkl` | Conversion tables for the TCP flag and the protocol |
| `ML_Model.ipynb` | Trains and compares four models |
| `dataset/` | KDD Cup 1999 10% subset |
| `assets/` | Logo and icon |
| `build_exe.bat` | Builds `SNDS.exe` |

## Rule format
```
alert <tcp|udp|icmp|any> <src ip> <src port> -> <dst ip> <dst port> <message>
```

## Run the ready program
Download `SNDS_App.zip` from **Releases**, extract it, and run `SNDS.exe` as
Administrator. Npcap must be installed.

## Run from source (Windows, as Administrator)
1. Install [Npcap](https://npcap.com) and [Wireshark](https://www.wireshark.org).
2. `python -m venv venv`
3. `venv\Scripts\python.exe -m pip install -r Requirements.txt`
4. `venv\Scripts\python.exe SNDS.py`

## Model results (KDD Cup 1999 test set, 163,027 connections)
| Model | Accuracy | Training time |
|---|---|---|
| Gaussian Naive Bayes | 85.32% | 0.25 s |
| Decision Tree | 99.18% | 0.56 s |
| Gradient Boosting | 99.70% | 121.22 s |
| **Random Forest** | **99.75%** | **2.57 s** |

## Limitations
- KDD Cup 1999 is an old dataset, so the live accuracy is lower than the test accuracy.
- SNDS detects but does not block; blocking is done by pfSense.

## Safety
All tests were run inside an isolated VirtualBox lab on the author's own machines.

# Honeypot Detection Tool

A Python-based utility for penetration testers to identify potential honeypots on a network.  
It analyzes open ports, response times, and service behavior, then calculates a honeypot likelihood score.  
Results can be exported in JSON or CSV format for reporting.

---

## 🚀 Features
- Scan specific ports or entire port ranges.
- Measure response delay to detect suspiciously fast/slow services.
- Honeypot likelihood scoring.
- Export results in **JSON** or **CSV**.
- Lightweight and easy to use.

---

## 📦 Installation
```bash
# Clone the repository
git clone https://github.com/suubrat/honeypot.py.git
cd honeypot.py

# Install dependencies
pip install -r requirements.txt


python3 honeypot.py -t 192.168.1.10 --ports 22,80,443


output:-
[+] Starting scan on 192.168.1.10 | Ports: 22, 80, 443
[+] Port 22 open (response: 0.003s)
[+] Port 80 open (response: 0.005s)
[!] Honeypot Likelihood Score: 40/100
[+] Report saved to result.json



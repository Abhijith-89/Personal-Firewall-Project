# Personal Firewall with GUI

## Overview
This project is a Python-based personal firewall that monitors traffic, blocks packets based on rules, and provides a GUI for live monitoring.

## Abstract
This project demonstrates the development of a lightweight personal firewall in Python. It monitors network traffic, applies rule-based filtering, and logs blocked activity. A Tkinter-based GUI enables real-time monitoring, making the solution simple yet effective for basic network security.

## Features
- Block traffic by ports and IPs  
- Log blocked packets into SQLite  
- GUI with live monitoring (Tkinter)  
- Export logs to CSV  

## Project Structure
- `firewall.py` - CLI firewall  
- `firewall_gui.py` - GUI firewall  
- `rules.json` - Firewall rules  
- `logs/` - SQLite and CSV logs  
- `report.docx` - Project report  
- `README.docx` – Documentation  

## Tools Used
- Python 3  
- Scapy (for packet sniffing and filtering)  
- Tkinter (for GUI development)  
- SQLite (for log storage)  
- CSV export for reporting  

## Usage
Install dependencies:  
```bash
pip install scapy
```

Run CLI firewall:  
```bash
sudo python3 firewall.py
```

Run GUI firewall:  
```bash
sudo python3 firewall_gui.py
```

## Steps Involved
1. Install Python and required libraries (Scapy, Tkinter, SQLite3).  
2. Develop firewall rules in JSON format to allow/deny specific IPs and ports.  
3. Implement Python script (`firewall.py`) to capture and filter packets based on rules.  
4. Create a GUI (`firewall_gui.py`) for live monitoring of logs and rule enforcement.  
5. Log traffic details into SQLite and export blocked logs into CSV.  
6. Test the firewall using tools like Nmap and Metasploitable.  

## Rules Configuration
Edit `rules.json` to define blocked ports and IPs:  
```json
{
  "block_ports": [23, 445, 3389],
  "block_ips": ["192.168.1.100"]
}
```

## Findings
- Successfully built a firewall capable of blocking unwanted traffic.  
- The GUI allowed real-time monitoring of network traffic and blocked packets.  
- SQLite database was effective for structured logging and CSV export.  
- Firewall rules could be customized dynamically using the JSON rules file.  

---

**Author:** Abhijith Sypireddy

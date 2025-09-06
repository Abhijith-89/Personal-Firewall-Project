import json
import sqlite3
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP

# Load firewall rules
with open("rules.json", "r") as f:
    rules = json.load(f)

# Setup database
conn = sqlite3.connect("logs/firewall_log.db")
cursor = conn.cursor()
cursor.execute('''CREATE TABLE IF NOT EXISTS blocked_packets
                  (time TEXT, src_ip TEXT, dst_ip TEXT, protocol TEXT, port INTEGER, reason TEXT)''')
conn.commit()

def log_packet(src, dst, proto, port, reason):
    time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("INSERT INTO blocked_packets VALUES (?, ?, ?, ?, ?, ?)",
                   (time, src, dst, proto, port, reason))
    conn.commit()
    print(f"[BLOCKED] {src} -> {dst} | {proto}:{port} | {reason}")

def packet_handler(pkt):
    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst
        proto = "TCP" if pkt.haslayer(TCP) else "UDP" if pkt.haslayer(UDP) else "IP"
        port = pkt[TCP].dport if pkt.haslayer(TCP) else pkt[UDP].dport if pkt.haslayer(UDP) else None

        # Rule checks
        if src in rules["block_ips"]:
            log_packet(src, dst, proto, port, "Blocked Source IP")
            return
        if port and port in rules["block_ports"]:
            log_packet(src, dst, proto, port, "Blocked Destination Port")
            return

        # Otherwise allow
        print(f"[ALLOWED] {src} -> {dst} | {proto}:{port}")

print("🔥 Personal Firewall started...")
sniff(filter="ip", prn=packet_handler, store=False)

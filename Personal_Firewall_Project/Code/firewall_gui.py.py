import json
import sqlite3
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP
import tkinter as tk
from tkinter import scrolledtext, filedialog, messagebox
import threading
import csv

# Load firewall rules
with open("rules.json", "r") as f:
    rules = json.load(f)

# Setup database
conn = sqlite3.connect("logs/firewall_log.db")
cursor = conn.cursor()
cursor.execute('''CREATE TABLE IF NOT EXISTS blocked_packets
                  (time TEXT, src_ip TEXT, dst_ip TEXT, protocol TEXT, port INTEGER, reason TEXT)''')
conn.commit()

# Tkinter GUI
root = tk.Tk()
root.title("🔥 Personal Firewall Monitor 🔥")
root.geometry("900x500")

log_box = scrolledtext.ScrolledText(root, width=110, height=25, bg="black", fg="white")
log_box.pack(pady=10)

running = False  # Flag for start/stop

def log_packet(src, dst, proto, port, reason, status="BLOCKED"):
    time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if status == "BLOCKED":
        cursor.execute("INSERT INTO blocked_packets VALUES (?, ?, ?, ?, ?, ?)",
                       (time, src, dst, proto, port, reason))
        conn.commit()
        tag = "BLOCKED"
    else:
        tag = "ALLOWED"
    
    log_line = f"[{status}] {time} | {src} -> {dst} | {proto}:{port} | {reason}\n"
    log_box.insert(tk.END, log_line, tag)
    log_box.tag_config("BLOCKED", foreground="red")
    log_box.tag_config("ALLOWED", foreground="green")
    log_box.see(tk.END)

def packet_handler(pkt):
    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst
        proto = "TCP" if pkt.haslayer(TCP) else "UDP" if pkt.haslayer(UDP) else "IP"
        port = pkt[TCP].dport if pkt.haslayer(TCP) else pkt[UDP].dport if pkt.haslayer(UDP) else None

        if src in rules["block_ips"]:
            log_packet(src, dst, proto, port, "Blocked Source IP", status="BLOCKED")
            return
        if port and port in rules["block_ports"]:
            log_packet(src, dst, proto, port, "Blocked Destination Port", status="BLOCKED")
            return

        log_packet(src, dst, proto, port, "Allowed", status="ALLOWED")

def start_firewall():
    global running
    running = True
    threading.Thread(target=lambda: sniff(filter="ip", prn=packet_handler, store=False), daemon=True).start()
    messagebox.showinfo("Firewall", "Firewall Started!")

def stop_firewall():
    global running
    running = False
    messagebox.showinfo("Firewall", "Firewall Stopped! (Restart program to resume sniffing)")

def export_logs():
    file_path = filedialog.asksaveasfilename(defaultextension=".csv",
                                             filetypes=[("CSV files", "*.csv")])
    if not file_path:
        return
    
    cursor.execute("SELECT * FROM blocked_packets")
    rows = cursor.fetchall()

    with open(file_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Time", "Source IP", "Destination IP", "Protocol", "Port", "Reason"])
        writer.writerows(rows)

    messagebox.showinfo("Export", f"Logs exported successfully to {file_path}")

# Buttons
btn_frame = tk.Frame(root)
btn_frame.pack()

start_btn = tk.Button(btn_frame, text="▶ Start Firewall", bg="green", fg="white", command=start_firewall)
start_btn.grid(row=0, column=0, padx=10)

stop_btn = tk.Button(btn_frame, text="⏹ Stop Firewall", bg="red", fg="white", command=stop_firewall)
stop_btn.grid(row=0, column=1, padx=10)

export_btn = tk.Button(btn_frame, text="💾 Export Logs", bg="blue", fg="white", command=export_logs)
export_btn.grid(row=0, column=2, padx=10)

root.mainloop()

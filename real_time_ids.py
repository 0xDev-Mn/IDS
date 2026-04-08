from scapy.all import sniff, IP, TCP
from collections import defaultdict
from joblib import load
import pandas as pd
import time
import json
import os

ALERT_FILE = "alerts.json"

if not os.path.exists(ALERT_FILE):
    with open(ALERT_FILE, "w") as f:
        json.dump([], f)

print("🚀 Real-Time IDS Started...\n")

# =========================
# 📦 LOAD MODEL
# =========================
model = load("ids_model.joblib")
scaler = load("scaler.joblib")

# =========================
# 📊 TRACKING
# =========================
port_activity = defaultdict(set)
syn_count = defaultdict(int)
last_seen = {}

prev_time = None

# Alert control
last_alert_time = {}
alerted_ips = set()
ALERT_COOLDOWN = 10   # increased

# Feature names (must match training EXACTLY)
feature_names = [
    "packet_length",
    "protocol",
    "src_port",
    "dst_port",
    "syn_flag",
    "ack_flag",
    "time_diff"
]

# =========================
# 🧠 HELPER FUNCTIONS
# =========================

def log_alert(message):
    with open(ALERT_FILE, "r+") as f:
        data = json.load(f)
        data.append({
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "alert": message
        })
        f.seek(0)
        json.dump(data, f, indent=2)


def should_alert(ip, alert_type):
    key = f"{ip}_{alert_type}"
    current_time = time.time()

    if key not in last_alert_time or current_time - last_alert_time[key] > ALERT_COOLDOWN:
        last_alert_time[key] = current_time
        return True
    return False


def cleanup_old_entries():
    """Remove stale IP data every few seconds"""
    current_time = time.time()
    for ip in list(last_seen.keys()):
        if current_time - last_seen[ip] > 20:  # 20 sec inactivity
            port_activity[ip].clear()
            syn_count[ip] = 0


def is_local_noise(src, dst):
    return (
        src.startswith("127.") and dst.startswith("127.") and
        (src.endswith(".53") or dst.endswith(".53"))
    )

# =========================
# 📡 PACKET PROCESSING
# =========================

def process_packet(pkt):
    global prev_time

    if IP not in pkt:
        return

    src = pkt[IP].src
    dst = pkt[IP].dst
    length = len(pkt)
    protocol = pkt[IP].proto

    if is_local_noise(src, dst):
        return

    # Track activity time
    last_seen[src] = time.time()

    # Ports
    sport = pkt.sport if hasattr(pkt, 'sport') else 0
    dport = pkt.dport if hasattr(pkt, 'dport') else 0

    # TCP flags
    syn_flag = 0
    ack_flag = 0

    if TCP in pkt:
        flags = pkt[TCP].flags
        syn_flag = int(flags & 0x02 != 0)
        ack_flag = int(flags & 0x10 != 0)

    # Time diff
    curr_time = float(pkt.time)
    time_diff = (curr_time - prev_time) if prev_time else 0
    prev_time = curr_time

    # =========================
    # 🚨 RULE DETECTION
    # =========================

    if dport != 0:
        port_activity[src].add(dport)

    # 🔥 PORT SCAN (Nmap detection)
    if len(port_activity[src]) >= 20:
        if should_alert(src, "port_scan"):
            alert = f"[PORT SCAN] {src} scanning {len(port_activity[src])} ports"
            print(alert)
            log_alert(alert)

    # 🔥 SYN FLOOD
    if syn_flag == 1 and ack_flag == 0:
        syn_count[src] += 1

    if syn_count[src] >= 50:
        if should_alert(src, "syn_flood"):
            alert = f"[SYN FLOOD] {src} sending many SYN packets"
            print(alert)
            log_alert(alert)

    # =========================
    # 🤖 ML DETECTION
    # =========================

    try:
        features = pd.DataFrame([[
            length,
            protocol,
            sport,
            dport,
            syn_flag,
            ack_flag,
            time_diff
        ]], columns=feature_names)

        features_scaled = scaler.transform(features)
        pred = model.predict(features_scaled)

        if pred[0] == -1:
            if should_alert(src, "anomaly"):
                alert = f"[ANOMALY] Suspicious packet from {src} → {dst}"
                print(alert)
                log_alert(alert)

    except Exception as e:
        print(f"[ML ERROR] {e}")

    # Cleanup old IPs
    cleanup_old_entries()


# =========================
# 🚀 START IDS
# =========================

sniff(iface="lo", prn=process_packet, store=0)

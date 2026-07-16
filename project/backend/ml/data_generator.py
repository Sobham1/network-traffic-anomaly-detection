import random
import time
import numpy as np

PROTOCOLS = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS"]
NORMAL_PORTS = [80, 443, 53, 22, 25]
ATTACK_PORTS = [23, 4444, 1337, 31337, 8080]

FEATURES = ["packetSize", "bytesIn", "bytesOut", "duration",
            "packetsIn", "packetsOut", "flagCount", "ttl"]

def generate_packet(force_anomaly=None):
    """
    Generate one synthetic network packet.
    force_anomaly=True  → always an attack
    force_anomaly=False → always normal
    force_anomaly=None  → 8% chance of attack (realistic ratio)
    """
    if force_anomaly is None:
        is_anomaly = random.random() < 0.08
    else:
        is_anomaly = force_anomaly

    ts = time.time()

    if not is_anomaly:
        return {
            "timestamp": ts,
            "packetSize":  round(random.uniform(200, 1000), 1),
            "bytesIn":     round(random.uniform(500, 4500), 1),
            "bytesOut":    round(random.uniform(200, 2200), 1),
            "duration":    round(random.uniform(0.01, 2.0), 4),
            "packetsIn":   random.randint(1, 20),
            "packetsOut":  random.randint(1, 15),
            "flagCount":   random.randint(0, 2),
            "ttl":         random.randint(60, 128),
            "protocol":    random.choice(PROTOCOLS[:3]),
            "port":        random.choice(NORMAL_PORTS),
            "isAnomaly":   False,
            "label":       "Normal",
        }

    # ── Attack types ──────────────────────────────────────────────────────────
    attack_type = random.randint(0, 3)

    if attack_type == 0:   # DDoS Flood
        return {
            "timestamp": ts,
            "packetSize":  round(random.uniform(8000, 10000), 1),
            "bytesIn":     round(random.uniform(50000, 100000), 1),
            "bytesOut":    round(random.uniform(50, 150), 1),
            "duration":    round(random.uniform(0.001, 0.005), 5),
            "packetsIn":   random.randint(500, 1000),
            "packetsOut":  random.randint(1, 3),
            "flagCount":   0,
            "ttl":         255,
            "protocol":    "UDP",
            "port":        random.randint(1, 65535),
            "isAnomaly":   True,
            "label":       "DDoS Flood",
        }

    elif attack_type == 1:  # Port Scan
        return {
            "timestamp": ts,
            "packetSize":  round(random.uniform(40, 80), 1),
            "bytesIn":     round(random.uniform(40, 80), 1),
            "bytesOut":    round(random.uniform(40, 80), 1),
            "duration":    round(random.uniform(0.0001, 0.001), 6),
            "packetsIn":   1,
            "packetsOut":  random.randint(500, 1500),
            "flagCount":   random.randint(6, 10),
            "ttl":         128,
            "protocol":    "TCP",
            "port":        random.randint(1, 65535),
            "isAnomaly":   True,
            "label":       "Port Scan",
        }

    elif attack_type == 2:  # Data Exfiltration
        return {
            "timestamp": ts,
            "packetSize":  round(random.uniform(1200, 1600), 1),
            "bytesIn":     round(random.uniform(200, 600), 1),
            "bytesOut":    round(random.uniform(50000, 100000), 1),
            "duration":    round(random.uniform(30, 300), 2),
            "packetsIn":   random.randint(3, 8),
            "packetsOut":  random.randint(100, 300),
            "flagCount":   1,
            "ttl":         64,
            "protocol":    "HTTP",
            "port":        21,
            "isAnomaly":   True,
            "label":       "Data Exfil",
        }

    else:                   # Suspicious
        return {
            "timestamp": ts,
            "packetSize":  round(random.uniform(400, 700), 1),
            "bytesIn":     round(random.uniform(1500, 4000), 1),
            "bytesOut":    round(random.uniform(800, 2500), 1),
            "duration":    round(random.uniform(0.5, 3.0), 3),
            "packetsIn":   random.randint(8, 25),
            "packetsOut":  random.randint(5, 15),
            "flagCount":   random.randint(4, 8),
            "ttl":         random.randint(20, 40),
            "protocol":    random.choice(["TCP", "UDP"]),
            "port":        random.choice(ATTACK_PORTS),
            "isAnomaly":   True,
            "label":       "Suspicious",
        }


def generate_dataset(n=300):
    """Generate n packets with realistic anomaly ratio."""
    return [generate_packet() for _ in range(n)]


def packets_to_matrix(packets):
    """Convert list of packet dicts to numpy feature matrix."""
    return np.array([[p[f] for f in FEATURES] for p in packets], dtype=np.float32)

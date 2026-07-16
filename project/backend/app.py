import os                        # for file path operations
import random                    # for random numbers
import numpy as np               # for math (mean, sigmoid, etc.)
import pandas as pd              # for Excel writing
from flask import Flask, jsonify, request, send_file


from flask_cors import CORS

import sys
sys.path.insert(0, os.path.dirname(__file__))
# os.path.dirname(__file__) = the folder this app.py is in
# We add it to the search path so "from ml.xxx import" works

from ml.data_generator import generate_dataset, generate_packet, packets_to_matrix, FEATURES
from ml.models import AnomalyDetector


app = Flask(__name__)
CORS(app)   # allow React to call our API

EXCEL_PATH = os.path.join(os.path.dirname(__file__), "network_analysis.xlsx")


_packet_counter = [300]



print("=" * 55)
print("STARTUP: Training models...")
print("=" * 55)

# Train both ML models on 2000 normal packets
detector = AnomalyDetector()
detector.train(n_normal=2000)

# ── Generate 300 packets and score them ──────────────────────
print("\nGenerating and scoring 300 packets...")

packets = generate_dataset(300)          # list of 300 packet dicts
scored  = detector.score_packets(packets) # adds iforest_score + ae_score

# ── Build a DataFrame (table) from the scored packets ────────
rows = []
for i, p in enumerate(scored):
    # enumerate() gives index i and value p at the same time
    rows.append({
        "ID"             : i + 1,
        "Protocol"       : p["protocol"],
        "Port"           : p["port"],
        "Packet Size (B)": round(p["packetSize"], 1),
        "Bytes In (KB)"  : round(p["bytesIn"] / 1000, 2),
        "Bytes Out (KB)" : round(p["bytesOut"] / 1000, 2),
        "Duration (s)"   : round(p["duration"], 4),
        "Packets In"     : p["packetsIn"],
        "Packets Out"    : p["packetsOut"],
        "Flag Count"     : p["flagCount"],
        "TTL"            : p["ttl"],
        "IF Score"       : p["iforest_score"],
        "AE Score"       : p["ae_score"],
        "Avg Score"      : round((p["iforest_score"] + p["ae_score"]) / 2, 4),
        "True Label"     : p["label"],
        "Detected As"    : "Anomaly" if (p["iforest_score"] + p["ae_score"]) / 2 > 0.42
                           else "Normal",
    })

df_all = pd.DataFrame(rows)
# Split into normal and anomaly subsets
df_normal  = df_all[df_all["Detected As"] == "Normal"].reset_index(drop=True)
df_anomaly = df_all[df_all["Detected As"] == "Anomaly"].reset_index(drop=True)

print(f"  Total   : {len(df_all)} packets")
print(f"  Normal  : {len(df_normal)}")
print(f"  Anomaly : {len(df_anomaly)}")

# ── Save to Excel with 3 sheets ───────────────────────────────
print(f"\nSaving Excel → {EXCEL_PATH}")
with pd.ExcelWriter(EXCEL_PATH, engine="openpyxl") as writer:
    df_all.to_excel(        writer, sheet_name="All Packets",     index=False)
    df_normal.to_excel(     writer, sheet_name="Normal Packets",  index=False)
    df_anomaly.to_excel(    writer, sheet_name="Anomaly Packets", index=False)
print("Excel saved.")

# ── Compute centroids ─────────────────────────────────────────
# Centroid = average score of each group
# np.array([...]) turns a Python list into a NumPy array
# NumPy arrays support math operations like subtraction and sqrt

normal_centroid  = np.array([
    df_normal["IF Score"].mean(),   # average IF score of all normal packets
    df_normal["AE Score"].mean()    # average AE score of all normal packets
])

anomaly_centroid = np.array([
    df_anomaly["IF Score"].mean(),
    df_anomaly["AE Score"].mean()
])

print(f"\nNormal  centroid → IF:{normal_centroid[0]:.4f}  AE:{normal_centroid[1]:.4f}")
print(f"Anomaly centroid → IF:{anomaly_centroid[0]:.4f}  AE:{anomaly_centroid[1]:.4f}")
print("\nFlask is ready!\n")



@app.route("/api/health")
def health():
    
    return jsonify({"status": "ok"})


# ── GET /api/data ─────────────────────────────────────────────
# React calls this once on page load to get all 300 packets
@app.route("/api/data")
def get_data():
   
    result = []
    for i, p in enumerate(scored):
        result.append({**p, "id": i})
        
    return jsonify(result)
    

# ── GET /api/packet ───────────────────────────────────────────
# React calls this every 800ms during live stream mode
@app.route("/api/packet")
def get_packet():
    _packet_counter[0] += 1              # increment the counter
    pkt    = generate_packet()           # make 1 new random packet
    scored_list = detector.score_packets([pkt])  # score it (returns a list)
    result = scored_list[0]              # get the first (only) item
    result["id"] = _packet_counter[0]   # attach the ID
    return jsonify(result)


# ── POST /api/classify ────────────────────────────────────────
# React sends a packet the user typed in
# We score it and classify using centroid distance
@app.route("/api/classify", methods=["POST"])
# methods=["POST"] means this endpoint only accepts POST requests
# POST is used when the browser is SENDING data to us
def classify():
    # request.json reads the JSON body that React sent
    data = request.json

   
    packet = {
        "packetSize"  : float(data.get("packetSize",  500)),
        "bytesIn"     : float(data.get("bytesIn",    1500)),
        "bytesOut"    : float(data.get("bytesOut",    800)),
        "duration"    : float(data.get("duration",    0.5)),
        "packetsIn"   : int(  data.get("packetsIn",    10)),
        "packetsOut"  : int(  data.get("packetsOut",    8)),
        "flagCount"   : int(  data.get("flagCount",     1)),
        "ttl"         : int(  data.get("ttl",          64)),
        "protocol"    : "TCP",        # hardcoded for simplicity
        "port"        : 80,
        "isAnomaly"   : False,
        "label"       : "Unknown",
    }

    # Score the packet using our trained model
    scored_list = detector.score_packets([packet])
    p = scored_list[0]

    
    point = np.array([p["iforest_score"], p["ae_score"]])

    # Euclidean distance formula:
    #   d = sqrt( (x1-x2)^2 + (y1-y2)^2 )
    
    dist_normal  = float(np.linalg.norm(point - normal_centroid))
    dist_anomaly = float(np.linalg.norm(point - anomaly_centroid))

    # Whichever centroid is closer → that is the result
    if dist_normal < dist_anomaly:
        classification = "SAFE"
        color          = "#00f5d4"   # teal for safe
    else:
        classification = "SUSPICIOUS"
        color          = "#ff4d6d"   # red for suspicious

    # Confidence = how far apart the two distances are
    # If one distance is much smaller, we are very confident
    total      = dist_normal + dist_anomaly + 1e-9   # 1e-9 avoids division by zero
    confidence = round(abs(dist_anomaly - dist_normal) / total * 100, 1)

    # Send back the result as JSON
    return jsonify({
        "iforest_score"  : p["iforest_score"],
        "ae_score"       : p["ae_score"],
        "avg_score"      : round((p["iforest_score"] + p["ae_score"]) / 2, 4),
        "dist_normal"    : round(dist_normal,  4),
        "dist_anomaly"   : round(dist_anomaly, 4),
        "classification" : classification,
        "color"          : color,
        "confidence"     : confidence,
    })



@app.route("/api/download")
def download():
    return send_file(
        EXCEL_PATH,
        as_attachment=True,
        # as_attachment=True → browser downloads it instead of opening it
        download_name="network_analysis.xlsx"
        # download_name = what the file will be called when saved
    )


# ── Start Flask ───────────────────────────────────────────────
if __name__ == "__main__":
    # __name__ == "__main__" is True only when you run this file directly
    # (not when it's imported by another file)
    app.run(debug=False, port=5000)
    # debug=False  → no auto-restart on code changes (safer for demos)
    # port=5000    → run at http://localhost:5000
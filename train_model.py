import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from joblib import dump

print("🚀 Training IDS Model...\n")

# =========================
# 📂 LOAD DATA
# =========================
df = pd.read_csv("network_data.csv")

# Fill missing values
df = df.fillna(0)

# =========================
# 🎯 SELECT FEATURES (MATCH REAL-TIME IDS)
# =========================
feature_names = [
    "packet_length",
    "protocol",
    "src_port",
    "dst_port",
    "syn_flag",
    "ack_flag",
    "time_diff"
]

features = df[feature_names]

# =========================
# ⚖️ SCALE DATA
# =========================
scaler = StandardScaler()
X = scaler.fit_transform(features)

# =========================
# 🤖 TRAIN MODEL
# =========================
model = IsolationForest(
    n_estimators=100,
    contamination=0.05,
    random_state=42
)

model.fit(X)

# =========================
# 💾 SAVE MODEL
# =========================
dump(model, "ids_model.joblib")
dump(scaler, "scaler.joblib")

print("✅ Model trained and saved successfully!")

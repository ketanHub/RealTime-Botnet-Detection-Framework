import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
import os

print("[+] Training demo botnet detection model...")

# Dummy dataset (flow-like features)
X = np.random.rand(500, 8)
y = np.random.choice(["BENIGN", "BOTNET"], size=500)

# Train model
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X, y)

# Save model
os.makedirs("models", exist_ok=True)
MODEL_PATH = "models/botnet_model.joblib"
joblib.dump(model, MODEL_PATH)

print(f"[✓] Model saved successfully at: {MODEL_PATH}")

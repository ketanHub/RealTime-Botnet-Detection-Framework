import joblib
import numpy as np

# -----------------------------
# Load trained model
# -----------------------------
MODEL_PATH = "model.joblib"   # change if needed

print("[+] Loading trained model...")
model = joblib.load(MODEL_PATH)

# -----------------------------
# Dummy test flow (example)
# Replace with real flow later
# -----------------------------
# Feature vector length must match training
n_features = model.n_features_in_

test_flow = np.random.rand(1, n_features)

# -----------------------------
# Prediction
# -----------------------------
prediction = model.predict(test_flow)[0]

if hasattr(model, "predict_proba"):
    confidence = np.max(model.predict_proba(test_flow)) * 100
else:
    confidence = None

# -----------------------------
# Output
# -----------------------------
print("\n===== Botnet Detection Result =====")
print(f"Prediction Label : {prediction}")

if confidence:
    print(f"Confidence Score : {confidence:.2f}%")

print("==================================")

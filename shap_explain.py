import joblib
import shap
import numpy as np
import matplotlib.pyplot as plt

# -----------------------------
# Load model
# -----------------------------
MODEL_PATH = "model.joblib"

print("[+] Loading trained model...")
model = joblib.load(MODEL_PATH)

# -----------------------------
# Dummy background data
# (Replace with training data if available)
# -----------------------------
n_features = model.n_features_in_
X_background = np.random.rand(50, n_features)

# Single instance to explain
X_test = np.random.rand(1, n_features)

# -----------------------------
# SHAP Explainer
# -----------------------------
print("[+] Initializing SHAP explainer...")
explainer = shap.Explainer(model, X_background)

shap_values = explainer(X_test)

# -----------------------------
# Plot
# -----------------------------
print("[+] Generating SHAP plot...")
shap.plots.bar(shap_values[0], show=False)

plt.title("SHAP Feature Importance for Botnet Detection")
plt.tight_layout()
plt.show()

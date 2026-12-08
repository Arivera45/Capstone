import pandas as pd
import joblib

# ============================================================
# Load Resources
# ============================================================

rf_model = joblib.load(
    "random_forest_model.joblib"
)

scores_df = pd.read_csv(
    "random_forest_scores.csv"
)

HIGH_THRESHOLD = 0.5562
MEDIUM_THRESHOLD = 0.2250

# ============================================================
# Risk Classification
# ============================================================

def risk_label(prob):

    if prob >= HIGH_THRESHOLD:
        return "HIGH"

    elif prob >= MEDIUM_THRESHOLD:
        return "MEDIUM"

    return "LOW"

# ============================================================
# Lookup or Predict
# ============================================================

def get_cve_risk(cve_id, feature_dict=None):

    existing = scores_df[
        scores_df["cve_id"] == cve_id
    ]

    # -----------------------------
    # Existing CVE
    # -----------------------------
    if len(existing) > 0:

        row = existing.iloc[0]

        return {
            "source": "dataset",
            "cve_id": cve_id,
            "probability": float(
                row["probability"]
            ),
            "risk": row["risk"]
        }

    # -----------------------------
    # New CVE
    # -----------------------------
    if feature_dict is None:

        return {
            "error": (
                "CVE not found and "
                "no feature data supplied."
            )
        }

    feature_df = pd.DataFrame(
        [feature_dict]
    )

    probability = (
        rf_model
        .predict_proba(feature_df)[0, 1]
    )

    return {
        "source": "model",
        "cve_id": cve_id,
        "probability": round(
            probability,
            4
        ),
        "risk": risk_label(
            probability
        )
    }
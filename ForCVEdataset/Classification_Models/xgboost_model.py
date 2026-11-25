from pathlib import Path
import joblib
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

from xgboost import XGBClassifier

# =====================================================
# Paths
# =====================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA_FILE = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "project_dataset.csv"
)

OUTPUT_DIR = PROJECT_ROOT / "results"
OUTPUT_DIR.mkdir(exist_ok=True)

# =====================================================
# Load Data
# =====================================================

df = pd.read_csv(DATA_FILE)

print(f"Dataset Shape: {df.shape}")

# =====================================================
# Target
# =====================================================

y = df["is_exploited"]

print("\nTarget Distribution")
print(y.value_counts())

# =====================================================
# Features
# =====================================================

X = df.drop(
    columns=[
        "is_exploited",
        "kev_within_7_days",
        "kev_within_30_days",
        "kev_within_90_days",
        "cve_id",
        "published",
        "description",
        "vendor",
        "product",
    ]
)

# =====================================================
# Feature Types
# =====================================================

categorical_features = (
    X.select_dtypes(include=["object"])
    .columns
    .tolist()
)

numeric_features = (
    X.select_dtypes(exclude=["object"])
    .columns
    .tolist()
)

print("\nCategorical Features:")
print(categorical_features)

print("\nNumeric Features:")
print(numeric_features)

# =====================================================
# Class Imbalance
# =====================================================

neg = (y == 0).sum()
pos = (y == 1).sum()

scale_pos_weight = neg / pos

print("\nScale Pos Weight:", round(scale_pos_weight, 2))

# =====================================================
# Preprocessing
# =====================================================

numeric_transformer = Pipeline(
    steps=[
        (
            "imputer",
            SimpleImputer(strategy="median")
        )
    ]
)

categorical_transformer = Pipeline(
    steps=[
        (
            "imputer",
            SimpleImputer(strategy="most_frequent")
        ),
        (
            "onehot",
            OneHotEncoder(handle_unknown="ignore")
        ),
    ]
)

preprocessor = ColumnTransformer(
    transformers=[
        (
            "num",
            numeric_transformer,
            numeric_features,
        ),
        (
            "cat",
            categorical_transformer,
            categorical_features,
        ),
    ]
)

# =====================================================
# Train/Test Split
# =====================================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    stratify=y,
    random_state=42,
)

# =====================================================
# XGBoost
# =====================================================

model = Pipeline(
    steps=[
        ("preprocessor", preprocessor),
        (
            "classifier",
            XGBClassifier(
                n_estimators=300,
                max_depth=6,
                learning_rate=0.05,
                subsample=0.8,
                colsample_bytree=0.8,
                scale_pos_weight=scale_pos_weight,
                objective="binary:logistic",
                eval_metric="logloss",
                random_state=42,
                n_jobs=-1,
            ),
        ),
    ]
)

print("\nTraining XGBoost...")

model.fit(X_train, y_train)

# =====================================================
# Predictions
# =====================================================

predictions = model.predict(X_test)

probabilities = model.predict_proba(X_test)[:, 1]

# =====================================================
# Metrics
# =====================================================

print("\nClassification Report")
print("=" * 60)
print(classification_report(y_test, predictions))

print("\nConfusion Matrix")
print("=" * 60)
print(confusion_matrix(y_test, predictions))

print("\nROC-AUC")
print("=" * 60)
print(round(roc_auc_score(y_test, probabilities), 4))

# =====================================================
# OVERFITTING CHECK
# =====================================================

train_probs = model.predict_proba(X_train)[:, 1]
test_probs = model.predict_proba(X_test)[:, 1]

train_auc = roc_auc_score(y_train, train_probs)
test_auc = roc_auc_score(y_test, test_probs)

difference = train_auc - test_auc

print("\nOverfitting Check")
print("=" * 60)
print(f"Train ROC-AUC : {train_auc:.4f}")
print(f"Test ROC-AUC  : {test_auc:.4f}")
print(f"Difference    : {difference:.4f}")

if difference < 0.03:
    print("Status: Very little evidence of overfitting")
elif difference < 0.05:
    print("Status: Mild overfitting")
elif difference < 0.10:
    print("Status: Moderate overfitting")
else:
    print("Status: Significant overfitting")

# =====================================================
# Risk Labels
# =====================================================

def risk_label(prob):
    if prob >= 0.70:
        return "HIGH"
    elif prob >= 0.30:
        return "MEDIUM"
    else:
        return "LOW"


risk_levels = [risk_label(p) for p in probabilities]

print("\nRisk Distribution")
print(pd.Series(risk_levels).value_counts())

# =====================================================
# Save Predictions
# =====================================================

results = pd.DataFrame(
    {
        "Actual": y_test.values,
        "Probability": probabilities,
        "Risk": risk_levels,
    }
)

results.to_csv(
    OUTPUT_DIR /
    "xgboost_predictions.csv",
    index=False,
)

# =====================================================
# Save Model
# =====================================================

joblib.dump(
    model,
    OUTPUT_DIR /
    "xgboost_model.pkl"
)

print(
    "\nModel saved:",
    OUTPUT_DIR /
    "xgboost_model.pkl"
)

# =====================================================
# Feature Importance
# =====================================================

feature_names = (
    model.named_steps["preprocessor"]
    .get_feature_names_out()
)

importance_values = (
    model.named_steps["classifier"]
    .feature_importances_
)

importance = pd.DataFrame(
    {
        "Feature": feature_names,
        "Importance": importance_values,
    }
).sort_values(
    "Importance",
    ascending=False,
)

print("\nTop 20 Features")
print("=" * 60)
print(importance.head(20))

importance.to_csv(
    OUTPUT_DIR /
    "xgboost_feature_importance.csv",
    index=False,
)

print(
    "\nFeature importance saved:",
    OUTPUT_DIR /
    "xgboost_feature_importance.csv"
)
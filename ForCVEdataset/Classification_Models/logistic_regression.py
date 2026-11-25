from pathlib import Path
import joblib
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import (
    OneHotEncoder,
    StandardScaler,
)

# =====================================================
# Paths
# =====================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA_FILE = (
    PROJECT_ROOT /
    "data" /
    "processed" /
    "project_dataset.csv"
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
# Preprocessing
# =====================================================

numeric_transformer = Pipeline(
    steps=[
        (
            "imputer",
            SimpleImputer(strategy="median")
        ),
        (
            "scaler",
            StandardScaler()
        ),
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
# Split Data
# =====================================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y,
)

# =====================================================
# Model
# =====================================================

model = Pipeline(
    steps=[
        ("preprocessor", preprocessor),
        (
            "classifier",
            LogisticRegression(
                class_weight="balanced",
                max_iter=5000,
                random_state=42,
            ),
        ),
    ]
)

print("\nTraining Logistic Regression...")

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
print(round(
    roc_auc_score(
        y_test,
        probabilities
    ),
    4
))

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


risk_levels = [
    risk_label(p)
    for p in probabilities
]

print("\nRisk Distribution")
print(
    pd.Series(
        risk_levels
    ).value_counts()
)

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
    "logistic_regression_predictions.csv",
    index=False,
)

# =====================================================
# Save Model
# =====================================================

joblib.dump(
    model,
    OUTPUT_DIR /
    "logistic_regression_model.pkl"
)

print(
    "\nModel saved:"
    f" {OUTPUT_DIR / 'logistic_regression_model.pkl'}"
)

# =====================================================
# Feature Importance
# =====================================================

feature_names = (
    model
    .named_steps["preprocessor"]
    .get_feature_names_out()
)

coefficients = (
    model
    .named_steps["classifier"]
    .coef_[0]
)

importance = pd.DataFrame(
    {
        "Feature": feature_names,
        "Coefficient": coefficients,
        "Absolute": abs(coefficients),
    }
)

importance = (
    importance
    .sort_values(
        "Absolute",
        ascending=False
    )
)

print("\nTop 20 Most Influential Features")
print("=" * 60)

print(
    importance[
        ["Feature", "Coefficient"]
    ]
    .head(20)
)

importance.to_csv(
    OUTPUT_DIR /
    "logistic_regression_feature_importance.csv",
    index=False,
)

print(
    "\nFeature importance saved:"
    f" {OUTPUT_DIR / 'logistic_regression_feature_importance.csv'}"
)
# =====================================================
# Grouped Feature Importance
# =====================================================

feature_names = (
    model
    .named_steps["preprocessor"]
    .get_feature_names_out()
)

coefficients = abs(
    model
    .named_steps["classifier"]
    .coef_[0]
)

importance = pd.DataFrame({
    "feature": feature_names,
    "importance": coefficients
})

# Group one-hot encoded features
importance["group"] = (
    importance["feature"]
    .str.split("__")
    .str[1]
    .str.split("_")
    .str[0]
)

group_importance = (
    importance
    .groupby("group")["importance"]
    .sum()
    .sort_values(ascending=False)
)

print("\nGrouped Feature Importance")
print("=" * 60)
print(group_importance)

# =====================================================
# EPSS Importance
# =====================================================

print("\nEPSS Features")
print("=" * 60)

epss_features = importance[
    importance["feature"].str.contains(
        "epss",
        case=False,
        na=False
    )
].sort_values(
    "importance",
    ascending=False
)

print(epss_features)

# =====================================================
# Top Non-CWE Features
# =====================================================

print("\nTop Non-CWE Features")
print("=" * 60)

non_cwe = importance[
    ~importance["feature"].str.contains(
        "cwe",
        case=False,
        na=False
    )
]

print(
    non_cwe
    .sort_values(
        "importance",
        ascending=False
    )
    .head(20)
)
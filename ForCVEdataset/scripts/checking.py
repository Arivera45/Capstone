import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import OneHotEncoder

from sklearn.model_selection import train_test_split

from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score,
    average_precision_score
)

from lightgbm import LGBMClassifier

# ==================================================
# LOAD DATA
# ==================================================

df = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\project_dataset.csv"
)

print("Dataset Shape:", df.shape)

# ==================================================
# TARGET
# ==================================================

y = df["kev_within_90_days"].astype(int)

print("\nTarget Distribution")
print(y.value_counts())

# ==================================================
# FEATURES
# ==================================================

feature_cols = [

    "cvss_score",
    "exploitability_score",
    "impact_score",
    "reference_count",
    "description_length",

    "epss_d1",
    "epss_available_day0",

    "severity",
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "scope",

    "confidentiality",
    "integrity",
    "availability",

    "cwe",
    "vendor",
    "product"
]

X = df[feature_cols]

# ==================================================
# TRAIN TEST SPLIT
# ==================================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# ==================================================
# CLASS IMBALANCE
# ==================================================

negatives = (y_train == 0).sum()
positives = (y_train == 1).sum()

scale_pos_weight = negatives / positives

print("\nScale Pos Weight:", scale_pos_weight)

# ==================================================
# FEATURE GROUPS
# ==================================================

numeric_features = [
    "cvss_score",
    "exploitability_score",
    "impact_score",
    "reference_count",
    "description_length",
    "epss_d1",
    "epss_available_day0"
]

categorical_features = [
    "severity",
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "scope",
    "confidentiality",
    "integrity",
    "availability",
    "cwe",
    "vendor",
    "product"
]

# ==================================================
# PREPROCESSING
# ==================================================

numeric_transformer = Pipeline(
    steps=[
        ("imputer", SimpleImputer(strategy="median"))
    ]
)

categorical_transformer = Pipeline(
    steps=[
        ("imputer", SimpleImputer(strategy="most_frequent")),
        (
            "encoder",
            OneHotEncoder(
                handle_unknown="ignore",
                sparse=False
            )
        )
    ]
)

preprocessor = ColumnTransformer(
    transformers=[
        (
            "num",
            numeric_transformer,
            numeric_features
        ),
        (
            "cat",
            categorical_transformer,
            categorical_features
        )
    ]
)

# ==================================================
# LIGHTGBM
# ==================================================

lgbm = LGBMClassifier(
    objective="binary",

    n_estimators=200,
    learning_rate=0.05,

    max_depth=8,
    num_leaves=31,

    subsample=0.8,
    colsample_bytree=0.8,

    scale_pos_weight=scale_pos_weight,

    random_state=42,
    n_jobs=4
)

model = Pipeline(
    steps=[
        ("preprocessor", preprocessor),
        ("classifier", lgbm)
    ]
)

# ==================================================
# TRAIN
# ==================================================

print("\nTraining LightGBM...")

model.fit(
    X_train,
    y_train
)

# ==================================================
# PREDICT
# ==================================================

preds = model.predict(X_test)

probs = model.predict_proba(X_test)[:, 1]

# ==================================================
# EVALUATE
# ==================================================

print("\nClassification Report")
print("=" * 60)

print(
    classification_report(
        y_test,
        preds
    )
)

print("\nConfusion Matrix")
print("=" * 60)

print(
    confusion_matrix(
        y_test,
        preds
    )
)

print("\nROC-AUC")
print("=" * 60)

print(
    roc_auc_score(
        y_test,
        probs
    )
)

print("\nPR-AUC")
print("=" * 60)

print(
    average_precision_score(
        y_test,
        probs
    )
)
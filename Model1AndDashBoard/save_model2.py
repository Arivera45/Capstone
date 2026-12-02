"""Fit the model2 XGBoost pipeline and save it for scoring a new CVE."""

from pathlib import Path

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "project_dataset.csv"
OUT = ROOT / "results" / "model2_xgboost.joblib"

DROPPED = [
    "is_exploited", "kev_within_7_days", "kev_within_30_days", "kev_within_90_days",
    "cve_id", "published", "description", "vendor", "product",
]


def main():
    frame = pd.read_csv(DATA)
    features = frame.drop(columns=DROPPED)
    target = frame["is_exploited"]
    train_x, _, train_y, _ = train_test_split(
        features, target, test_size=0.20, random_state=42, stratify=target,
    )
    numeric = features.select_dtypes(exclude=["object"]).columns.tolist()
    categorical = features.select_dtypes(include=["object"]).columns.tolist()
    preprocessor = ColumnTransformer([
        ("num", Pipeline([("imputer", SimpleImputer(strategy="median"))]), numeric),
        ("cat", Pipeline([
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("onehot", OneHotEncoder(handle_unknown="ignore")),
        ]), categorical),
    ])
    model = Pipeline([
        ("preprocessor", preprocessor),
        ("classifier", XGBClassifier(
            n_estimators=300,
            max_depth=6,
            learning_rate=0.05,
            subsample=0.8,
            colsample_bytree=0.8,
            scale_pos_weight=float((target == 0).sum() / (target == 1).sum()),
            objective="binary:logistic",
            eval_metric="logloss",
            random_state=42,
            n_jobs=-1,
        )),
    ])
    model.fit(train_x, train_y)
    OUT.parent.mkdir(exist_ok=True)
    joblib.dump(model, OUT)
    print(f"Saved {OUT}")


if __name__ == "__main__":
    main()

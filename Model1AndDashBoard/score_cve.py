"""Score a CVE on its publication day.

The timing chances come from the saved hazard bundle. The risk word comes from
the XGBoost pipeline trained in model2_classification.ipynb. Neither score uses
the listing date or the exploited label.
"""

from __future__ import annotations

import pickle
import re
from functools import lru_cache
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
BUNDLE_PATH = ROOT / "model1_scoring_bundle.pkl"
CLASSIFIER_PATH = ROOT / "results" / "model2_xgboost.joblib"
DATASET_PATH = ROOT / "project_dataset.csv"

NUMERIC = [
    "reference_count", "cvss_score", "exploitability_score", "impact_score",
    "description_length", "epss_d1", "epss_available_day0",
]
CATEGORICAL_RAW = [
    "cwe", "severity", "attack_vector", "attack_complexity", "privileges_required",
    "user_interaction", "scope", "confidentiality", "integrity", "availability",
]
CVSS_CAT = [
    "severity", "attack_vector", "attack_complexity",
    "privileges_required", "user_interaction", "scope",
]
RISK_WORDS = {"HIGH": "High", "MEDIUM": "Moderate", "LOW": "Low"}
MISSING_NAME = {"unknown", "n/a", "na", "none", "-", ""}


class SeedEnsemble:
    def __init__(self, models):
        self.models = models

    def predict(self, X, num_iteration=None):
        scores = [m.predict(X, raw_score=True, num_iteration=num_iteration) for m in self.models]
        z = np.mean(scores, axis=0)
        return 1 / (1 + np.exp(-z))


def risk_word(probability):
    if probability >= 0.70:
        return "High"
    if probability >= 0.30:
        return "Moderate"
    return "Low"


def _norm_name(value, suffix):
    if not isinstance(value, str):
        return np.nan
    text = value.strip().lower()
    for _ in range(2):
        text = re.sub(suffix, "", text).strip(" ,.")
    if text in MISSING_NAME:
        return np.nan
    return text or np.nan


def _clean_text(text, patterns):
    text = "" if text is None or (isinstance(text, float) and np.isnan(text)) else str(text)
    text = re.sub(patterns["markers"], " ", text, flags=re.I)
    text = re.sub(patterns["exploit_clause"], "", text, flags=re.I)
    sentences = re.split(r"(?<=\.)\s+(?=[A-Z])", text)
    kept = [part for part in sentences if not re.search(patterns["exploit_words"], part, flags=re.I)]
    return re.sub(r"\s+", " ", " ".join(kept)).strip()


def _groups(frame, key, date_col):
    usable = frame[[key, date_col]].dropna()
    return {name: dates.sort_values().to_numpy() for name, dates in usable.groupby(key)[date_col]}


def _count_before(groups, key, day, days):
    if key is None or (isinstance(key, float) and np.isnan(key)) or pd.isna(day):
        return 0.0
    dates = groups.get(key)
    if dates is None:
        return 0.0
    when = np.datetime64(pd.Timestamp(day).normalize())
    return float(np.searchsorted(dates, when) - np.searchsorted(dates, when - np.timedelta64(days, "D")))


@lru_cache(maxsize=1)
def _bundle():
    blob = pickle.load(open(BUNDLE_PATH, "rb"))
    model = SeedEnsemble([lgb.Booster(model_str=text) for text in blob["boosters"]])
    kev = blob["kev_history"].copy()
    history = blob["cve_history"].copy()
    kev["dateAdded"] = pd.to_datetime(kev["dateAdded"])
    history["pub_day"] = pd.to_datetime(history["pub_day"])
    return {
        "model": model,
        "features": blob["features"],
        "categories": blob["categories"],
        "top_cwe": set(blob["top_cwe"]),
        "phrases": blob["phrases"],
        "patterns": blob["patterns"],
        "bounds": blob["windows"],
        "kev_vendor": _groups(kev, "vendor_n", "dateAdded"),
        "kev_product": _groups(kev, "product_n", "dateAdded"),
        "cve_vendor": _groups(history, "vendor_n", "pub_day"),
        "cve_product": _groups(history, "product_n", "pub_day"),
    }


@lru_cache(maxsize=1)
def _classifier():
    if not CLASSIFIER_PATH.exists():
        raise FileNotFoundError(f"Missing {CLASSIFIER_PATH.name}. Train it from model2_classification.ipynb.")
    return joblib.load(CLASSIFIER_PATH)


@lru_cache(maxsize=1)
def _dataset():
    frame = pd.read_csv(DATASET_PATH, parse_dates=["published"])
    frame["cve_id"] = frame["cve_id"].str.upper()
    day = frame["published"].dt.normalize()
    present = frame["epss_d1"].where(frame["epss_available_day0"] == 1)
    frame["epss_pct_day0"] = present.groupby(day).rank(method="average", pct=True) * 100
    return frame.set_index("cve_id", drop=False)


def known_cve(cve_id):
    return str(cve_id).upper() in _dataset().index


def _names(vendor, product, suffix):
    vendor_n = _norm_name(vendor, suffix)
    product_n = _norm_name(product, suffix)
    if pd.isna(product_n):
        return vendor_n, np.nan
    return vendor_n, f"{vendor_n if pd.notna(vendor_n) else '?'} | {product_n}"


def _timing_frame(record, published):
    ready = _bundle()
    suffix = ready["patterns"]["vendor_suffix"]
    vendor_n, product_n = _names(record.get("vendor"), record.get("product"), suffix)
    epss_available = int(record.get("epss_available_day0") or 0)
    epss = record.get("epss_d1")
    epss_day0 = float(epss) if epss_available == 1 and epss is not None and not pd.isna(epss) else np.nan
    if "epss_pct_day0" in record and record["epss_pct_day0"] is not None and not pd.isna(record["epss_pct_day0"]):
        epss_pct = float(record["epss_pct_day0"])
    elif np.isnan(epss_day0):
        epss_pct = np.nan
    else:
        epss_pct = 100.0
    cwe = record.get("cwe")
    if cwe is None or (isinstance(cwe, float) and np.isnan(cwe)) or str(cwe).strip() == "":
        cwe_f = "missing"
    elif str(cwe) in ready["top_cwe"]:
        cwe_f = str(cwe)
    else:
        cwe_f = "other"
    description = _clean_text(record.get("description"), ready["patterns"]).lower()
    row = {
        "epss_day0": epss_day0,
        "epss_log_day0": np.log10(max(epss_day0, 1e-6)) if not np.isnan(epss_day0) else np.nan,
        "epss_pct_day0": epss_pct,
        "epss_available_day0": epss_available,
        "cvss_score": record.get("cvss_score"),
        "exploitability_score": record.get("exploitability_score"),
        "impact_score": record.get("impact_score"),
        "cwe_f": cwe_f,
        "vendor_kev_2y": _count_before(ready["kev_vendor"], vendor_n, published, 730),
        "vendor_cves_1y": _count_before(ready["cve_vendor"], vendor_n, published, 365),
        "product_kev_2y": _count_before(ready["kev_product"], product_n, published, 730),
        "product_cves_1y": _count_before(ready["cve_product"], product_n, published, 365),
        "vendor_known": int(pd.notna(vendor_n)),
        "desc_words": len(description.split()) if description else 0,
    }
    for column in CVSS_CAT:
        value = record.get(column)
        row[column + "_f"] = "missing" if value is None or (isinstance(value, float) and np.isnan(value)) or str(value).strip() == "" else str(value)
    for name, pattern in ready["phrases"].items():
        row[name] = int(bool(re.search(pattern, description)))
    frame = pd.DataFrame([row])
    for column, levels in ready["categories"].items():
        frame[column] = pd.Categorical(frame[column], categories=levels)
    return frame


def _hazard(frame):
    ready = _bundle()
    features = ready["features"]
    bounds = ready["bounds"]
    survival = np.ones(len(frame))
    chances = {}
    for window, horizon in enumerate(bounds[1:-1]):
        scored = frame[features].copy()
        scored["window"] = window
        hazard = ready["model"].predict(scored[features + ["window"]])
        survival = survival * (1 - hazard)
        chances[f"p{horizon}"] = float(1 - survival[0])
    return chances


def _classify(record):
    description = "" if record.get("description") is None else str(record.get("description"))
    row = {column: record.get(column) for column in NUMERIC + CATEGORICAL_RAW}
    if row.get("description_length") is None or (isinstance(row["description_length"], float) and np.isnan(row["description_length"])):
        row["description_length"] = len(description)
    frame = pd.DataFrame([row])
    probability = float(_classifier().predict_proba(frame)[0, 1])
    return probability


def score_record(record):
    """Score one publication-day record. Dates and labels are not features."""
    published = pd.Timestamp(record.get("published") or record.get("t0"))
    chances = _hazard(_timing_frame(record, published))
    probability = _classify(record)
    vendor = record.get("vendor")
    product = record.get("product")
    return {
        "cve_id": None if record.get("cve_id") is None else str(record["cve_id"]).upper(),
        "vendor": None if vendor is None or (isinstance(vendor, float) and np.isnan(vendor)) else str(vendor),
        "product": None if product is None or (isinstance(product, float) and np.isnan(product)) else str(product),
        "published": str(published.date()),
        "description": "" if record.get("description") is None else str(record.get("description")),
        "p7": chances["p7"],
        "p30": chances["p30"],
        "p90": chances["p90"],
        "probability": round(probability, 6),
        "risk": risk_word(probability),
    }


def score_cve_id(cve_id):
    frame = _dataset()
    key = str(cve_id).upper()
    if key not in frame.index:
        raise KeyError(key)
    row = frame.loc[key]
    if isinstance(row, pd.DataFrame):
        row = row.iloc[0]
    record = row.to_dict()
    record["published"] = row["published"]
    return score_record(record)

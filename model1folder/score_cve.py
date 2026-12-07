"""Score a CVE on its publication day.

The timing chances come from the saved hazard bundle. The risk word comes from
the XGBoost pipeline trained in model2_classification.ipynb. Neither score uses
the listing date or the exploited label.
"""

from __future__ import annotations

import pickle
import re
import subprocess
import sys
from functools import lru_cache

import joblib
import xgboost  # before LightGBM; the other order crashes on this Mac
import lightgbm as lgb
import numpy as np
import pandas as pd

from project_paths import DATA, MODELS, RESULTS, ROOT

BUNDLE_PATH = MODELS / "model1_scoring_bundle.pkl"
CLASSIFIER_PATH = RESULTS / "model2_xgboost.joblib"
DATASET_PATH = DATA / "project_dataset.csv"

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
        "text_model": blob.get("text_model"),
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


def _embed_description(text):
    """RoBERTa in a separate process. Torch and XGBoost deadlock in one process."""
    code = (
        "import sys\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "from text_vectors import embed_texts\n"
        "vec = embed_texts([sys.stdin.read()], batch_size=1)\n"
        "sys.stdout.buffer.write(vec.astype('float32').tobytes())\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], input=text.encode(), capture_output=True, check=False)
    if proc.returncode != 0 or len(proc.stdout) != 768 * 4:
        detail = proc.stderr.decode(errors="replace")[-600:]
        raise RuntimeError("RoBERTa embedding failed. " + detail)
    return np.frombuffer(proc.stdout, dtype=np.float32).reshape(1, 768).copy()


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
    cleaned = _clean_text(record.get("description"), ready["patterns"])
    description = cleaned.lower()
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
    if "text_score" in ready["features"]:
        text_model = ready["text_model"]
        if text_model is None:
            raise RuntimeError("The saved hazard model expects a text score, but the bundle has no text model.")
        vector = _embed_description(cleaned)
        row["text_score"] = float(text_model.decision_function(vector)[0])
    frame = pd.DataFrame([row])
    for column, levels in ready["categories"].items():
        frame[column] = pd.Categorical(frame[column], categories=levels)
    return frame


PLAIN = {
    "epss_day0": "the exploitation chance known on publication day",
    "epss_log_day0": "that same first-day exploitation chance, on a compressed scale",
    "epss_pct_day0": "where that first-day chance sat among other CVEs published the same day",
    "epss_available_day0": "whether a first-day exploitation chance was available",
    "cvss_score": "the severity score known on publication day",
    "exploitability_score": "how easy an attack looked on publication day",
    "impact_score": "how much damage a successful attack would do",
    "severity_f": "the severity label",
    "attack_vector_f": "how an attacker would reach it",
    "attack_complexity_f": "how hard the attack is to pull off",
    "privileges_required_f": "what access an attacker needs first",
    "user_interaction_f": "whether a person has to click or open something",
    "scope_f": "whether a successful attack can spread beyond the vulnerable part",
    "cwe_f": "the kind of weakness",
    "vendor_kev_2y": "how many of this vendor's vulnerabilities were listed in the previous two years",
    "vendor_cves_1y": "how many vulnerabilities this vendor published in the previous year",
    "product_kev_2y": "how many of this product's vulnerabilities were listed in the previous two years",
    "product_cves_1y": "how many vulnerabilities this product had in the previous year",
    "vendor_known": "whether the vendor was named",
    "desc_words": "the length of the description",
    "kw_remote_code_exec": "the description mentions remote code execution",
    "kw_unauthenticated": "the description says no login is required",
    "kw_command_injection": "the description mentions command injection",
    "kw_auth_bypass": "the description mentions an authentication bypass",
    "kw_privilege_escalation": "the description mentions privilege escalation",
    "text_score": "the wording of the description",
}


def _drivers(frame, limit=5):
    """What moved the early listing score. The page does not recompute the chances from these."""
    ready = _bundle()
    features = list(ready["features"])
    cols = features + ["window"]
    total = np.zeros(len(features))
    for window in (0, 1):
        scored = frame[features].copy()
        scored["window"] = window
        pieces = []
        for model in ready["model"].models:
            contrib = model.predict(scored[cols], pred_contrib=True)[0]
            pieces.append(np.asarray(contrib[:len(features)], dtype=float))
        total += np.mean(pieces, axis=0)
    row = frame.iloc[0]
    order = sorted(range(len(features)), key=lambda i: abs(total[i]), reverse=True)
    drivers = []
    for index in order:
        if len(drivers) >= limit or abs(total[index]) < 1e-4:
            break
        raw = _shown(row[features[index]])
        if features[index] == "cwe_f" and raw == "other":
            continue
        value = raw
        if features[index].startswith("kw_") or features[index] in ("epss_available_day0", "vendor_known"):
            value = "yes" if value == 1 else "no"
        elif value == "missing":
            value = "not recorded"
        drivers.append({
            "what": PLAIN.get(features[index], features[index]),
            "value": value,
            "effect": "raised the chance" if total[index] > 0 else "lowered the chance",
        })
    return drivers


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


def _shown(val):
    if val is None or (isinstance(val, float) and np.isnan(val)):
        return None
    if isinstance(val, str):
        text = val.strip()
        return text or None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return str(val)
    return int(num) if num.is_integer() else round(num, 6)


def score_record(record):
    """Score one publication-day record. Dates and labels are not features."""
    published = pd.Timestamp(record.get("published") or record.get("t0"))
    probability = _classify(record)
    timing = _timing_frame(record, published)
    chances = _hazard(timing)
    drivers = _drivers(timing)
    vendor = record.get("vendor")
    product = record.get("product")
    epss_known = record.get("epss_available_day0") == 1
    return {
        "cve_id": None if record.get("cve_id") is None else str(record["cve_id"]).upper(),
        "vendor": None if vendor is None or (isinstance(vendor, float) and np.isnan(vendor)) else str(vendor),
        "product": None if product is None or (isinstance(product, float) and np.isnan(product)) else str(product),
        "published": str(published.date()),
        "description": "" if record.get("description") is None else str(record.get("description")),
        "day0": {
            "epss": _shown(record.get("epss_d1")) if epss_known else None,
            "cvss": _shown(record.get("cvss_score")),
            "severity": _shown(record.get("severity")),
            "attack_vector": _shown(record.get("attack_vector")),
            "attack_complexity": _shown(record.get("attack_complexity")),
            "privileges_required": _shown(record.get("privileges_required")),
            "user_interaction": _shown(record.get("user_interaction")),
            "scope": _shown(record.get("scope")),
            "exploitability": _shown(record.get("exploitability_score")),
            "impact": _shown(record.get("impact_score")),
            "cwe": _shown(record.get("cwe")),
        },
        "p7": chances["p7"],
        "p30": chances["p30"],
        "p90": chances["p90"],
        "probability": round(probability, 6),
        "risk": risk_word(probability),
        "drivers": drivers,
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

"""Build RoBERTa vectors, fit the text score, and save the hazard model with it.

Runs the Model 1 cells that prepare features, then refits the five-seed
LightGBM hazard on the structured features plus text_score. Settings stay
the ones already chosen on the walk-forward blocks: 15 leaves, 400 minimum
rows, 100 rounds.
"""

import json
import os
import pickle
import shutil
import sys
import time
from pathlib import Path

os.environ.setdefault("MPLBACKEND", "Agg")
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))

nb = json.loads((ROOT / "Model1_Transformer.ipynb").read_text())
ns = {"__name__": "__main__"}


def display(*args, **kwargs):
    for item in args:
        text = item.to_string() if hasattr(item, "to_string") else str(item)
        print(text, flush=True)


class Markdown(str):
    pass


ns["display"] = display
ns["Markdown"] = Markdown

CELLS = [4, 5, 7, 9, 11, 13, 15, 17, 19, 21, 24, 26, 28, 31]
for index in CELLS:
    source = "".join(nb["cells"][index]["source"])
    print(f"\n===== cell {index} =====", flush=True)
    started = time.time()
    exec(compile(source, f"Model1_Transformer.ipynb cell {index}", "exec"), ns, ns)
    print(f"===== cell {index} done in {time.time() - started:.0f}s =====", flush=True)

if not ns["HAVE_TEXT"]:
    raise RuntimeError("Text vectors were not built, so the text score was not fit.")

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

params = {"num_leaves": 15, "min_child_samples": 400}
rounds = 100
feats = ns["TABULAR"] + ["text_score"]
name = "Hazard GBM + text score"

pieces = []
for i, (start, end) in enumerate(ns["FOLDS"]):
    frame = ns["with_text"](ns["df"], ns["FOLD_TEXT"][i])
    train = frame[frame["t0"] < start]
    booster = ns["fit_hazard"](train, feats, params, start, rounds)
    target = frame[ns["in_block"](frame, start, end)]
    scores = ns["hazard_to_probs"](booster, target, feats, rounds)
    part = target[["cve_id", "t0", "event_days", "y7", "y30", "y90"]].copy()
    part["split"] = "walk-forward block"
    pieces.append(part.join(scores))
    print(f"Walk-forward block {i + 1} scored: {len(part):,} rows", flush=True)

final = ns["with_text"](ns["df"], ns["TEXT_FINAL"])
develop = final[final["split"] == "development"].reset_index(drop=True)
test = final[final["split"] == "test"].reset_index(drop=True)
print(f"Fitting five-seed hazard on {len(develop):,} development rows", flush=True)
model = ns["fit_ensemble"](develop, feats, params, ns["VALID_END"], rounds)
test_scores = ns["hazard_to_probs"](model, test, feats)
order_ok = bool((test_scores["p7"] <= test_scores["p30"] + 1e-8).all() and (test_scores["p30"] <= test_scores["p90"] + 1e-8).all())
print("2024 order held (p7 <= p30 <= p90):", order_ok)
for horizon in (7, 30, 90):
    y = test[f"y{horizon}"].to_numpy()
    p = test_scores[f"p{horizon}"].to_numpy()
    print(f"  text score model PR-AUC {horizon}d: {average_precision_score(y, p):.4f}")

old_path = ns["MODELS"] / "model1_predictions.parquet"
if old_path.exists():
    old = pd.read_parquet(old_path)
    old_test = old[old["split"] == "test"].set_index("cve_id")
    aligned = test.set_index("cve_id")
    shared = aligned.index.intersection(old_test.index)
    for horizon in (7, 30, 90):
        y = aligned.loc[shared, f"y{horizon}"].to_numpy()
        previous = old_test.loc[shared, f"p{horizon}"].to_numpy()
        print(f"  structured-only PR-AUC {horizon}d: {average_precision_score(y, previous):.4f}")

test_out = test[["cve_id", "t0", "split", "event_days", "y7", "y30", "y90"]].join(test_scores)
out = pd.concat(pieces + [test_out], ignore_index=True)

backup = ns["MODELS"] / "structured_only_backup"
backup.mkdir(exist_ok=True)
for filename in [
    "model1_predictions.parquet",
    "model1_features.json",
    "model1_text_models.pkl",
    "model1_scoring_bundle.pkl",
    *[f"model1_hazard_lgbm_seed{i}.txt" for i in range(1, 6)],
]:
    source = ns["MODELS"] / filename
    target = backup / filename
    if source.exists() and not target.exists():
        shutil.copy2(source, target)

for i, booster in enumerate(model.models, 1):
    booster.save_model(str(ns["MODELS"] / f"model1_hazard_lgbm_seed{i}.txt"))
out.to_parquet(ns["MODELS"] / "model1_predictions.parquet", index=False)

record = {
    "model": name,
    "features": feats,
    "categorical": [column for column in feats if column in ns["CATEGORICAL"]],
    "settings": {"params": params, "rounds": rounds},
    "windows": ns["BOUNDS"],
    "max_words": ns["MAX_WORDS"],
    "text_C": ns["best_C"],
    "final_training_date": str(ns["VALID_END"].date()),
    "walk_forward_blocks": [[str(a.date()), str(b.date())] for a, b in ns["FOLDS"]],
    "transformer": "roberta-base, mean pooled last hidden state",
}
json.dump(record, open(ns["MODELS"] / "model1_features.json", "w"), indent=1)
pickle.dump({"pca": ns["pca"], "text_model": ns["text_model"]}, open(ns["MODELS"] / "model1_text_models.pkl", "wb"))

bundle = {
    "model_name": name,
    "features": feats,
    "categorical": [column for column in feats if column in ns["CATEGORICAL"]],
    "categories": ns["CATS"],
    "top_cwe": list(ns["top_cwe"]),
    "phrases": ns["PHRASES"],
    "max_words": ns["MAX_WORDS"],
    "patterns": {
        "markers": ns["MARKERS"],
        "exploit_words": ns["EXPLOIT_WORDS"],
        "exploit_clause": ns["EXPLOIT_CLAUSE"],
        "vendor_suffix": ns["SUFFIX"],
    },
    "windows": ns["BOUNDS"],
    "settings": {"params": params, "rounds": rounds},
    "trained_on": str(ns["VALID_END"].date()),
    "pca": ns["pca"],
    "text_model": ns["text_model"],
    "text_C": ns["best_C"],
    "kev_history": ns["kev_rows"][["cveID", "vendor_n", "product_n", "dateAdded"]].reset_index(drop=True),
    "cve_history": ns["all_rows"][["cve_id", "vendor_n", "product_n", "pub_day"]].reset_index(drop=True),
    "boosters": [booster.model_to_string() for booster in model.models],
}
pickle.dump(bundle, open(ns["MODELS"] / "model1_scoring_bundle.pkl", "wb"))
print("Saved hazard model with text score.", flush=True)
print("Features:", len(feats), flush=True)
print("text_C:", ns["best_C"], flush=True)

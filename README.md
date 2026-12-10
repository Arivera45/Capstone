# Early warning for exploited vulnerabilities

Pace University, CS668 capstone. Group 12: Alexis Rivera, Yunus Emre Paksoy, Muhammad Ehtesham. Instructor: Prof. Krishna Bathula.

A new CVE is published with a description, a CVSS score, and sometimes a first-day EPSS score. CISA later adds some of those CVEs to the Known Exploited Vulnerabilities (KEV) catalog. The finished result of this project is a publication-day forecast of that listing, evaluated once on calendar **2024**.

The model estimates the chance a CVE is added to KEV within 7, 30, and 90 days. Settings were locked on publications from 3 November 2021 through 31 December 2023. The 2024 rows were scored after that, over **357** decision days. A temporal classifier that turns an exploitation probability into a High, Moderate, or Low word is still being worked on. It is described at the end and is not part of the 2024 result.

The dashboard shows the 7-, 30-, and 90-day chances, then writes one plain-language explanation from the description, the timing model’s drivers, a local literature index, and a Neo4j graph of CVEs. A local Llama model writes that paragraph. It does not change the scores. For a CVE already in `data/project_dataset.csv`, enter the id. For a CVE that is not in the file, the page asks for the publication-day fields and scores those. The three chances stay in order: the 7-day chance is at most the 30-day chance, which is at most the 90-day chance.

## Data

`data/project_dataset.csv` has **238,883** rows and **26** columns, one row per CVE. Publication dates run from 2021 through November 2026.

| Year | CVEs |
|---|---:|
| 2021 | 16,099 |
| 2022 | 24,111 |
| 2023 | 27,858 |
| 2024 | 38,764 |
| 2025 | 44,261 |
| 2026 | 87,790 |

Each row has the id, publication time, description, CWE, reference count, CVSS base score and vector, exploitability and impact, description length, first-day EPSS and a flag for whether that EPSS value was present, vendor, product, and the outcome columns `is_exploited`, `kev_within_7_days`, `kev_within_30_days`, and `kev_within_90_days`.

Those outcome columns are labels. They are not model inputs, and they are not sent to the explanation writer.

`data/known_exploited_vulnerabilities.csv` is the CISA KEV file. The timing labels are rebuilt from `published` and CISA `dateAdded`. The catalog file used in Model 1 has **1,729** entries, with the last `dateAdded` on 29 September 2026. The KEV catalog launched on **3 November 2021**. CVEs published before that date are left out of the timing model (**13,040** rows).

The file is about 128 MB. GitHub rejects a single file that large, so a clone may not include it. Copy `data/project_dataset.csv` into `data/` before training or scoring. `data/text_embeddings_roberta.npy` is the cached RoBERTa matrix and is gitignored for the same reason.

## 2024 test: will it be listed, and how soon?

The main model asks whether CISA adds the CVE within 7, 30, or 90 days of publication. The decision day is the publication day. A 30-day label is used in training only after 30 days have passed, and the same rule applies at 7 and 90 days. `dateAdded` is not a feature.

The model is a discrete-time hazard. The windows are 0–7, 7–30, 30–90, and 90–365 days. LightGBM estimates the chance of being listed inside each window given that the CVE was not listed earlier. The page reports the cumulative chances. Five LightGBM models, trained with different seeds, are averaged in log-odds and then passed through a sigmoid.

Development rows are publications from 3 November 2021 through 31 December 2023. Calendar 2024 is scored once. Settings were chosen on three walk-forward blocks inside the development period: 1 July 2022–1 January 2023, 1 January 2023–1 July 2023, and 1 July 2023–3 October 2023. The last block ends 90 days before 1 January 2024, so its 90-day labels are closed.

| Split | CVEs | Listed by day 7 | By day 30 | By day 90 | 30-day rate |
|---|---:|---:|---:|---:|---:|
| Development | 54,981 | 98 | 135 | 168 | 0.25% |
| Walk-forward blocks | 32,532 | 64 | 81 | 97 | 0.25% |
| 2024 test | 38,757 | 71 | 88 | 106 | 0.23% |

The 2024 test covers **357** decision days. Modelling rows from 3 November 2021 through 31 December 2024: **93,738**.

### Features known on publication day

The saved timing model uses 26 features:

- First-day EPSS, its log, its percentile among CVEs published that day, and whether a first-day EPSS value existed.
- CVSS score, exploitability, impact, and the vector fields (severity, attack vector, complexity, privileges, user interaction, scope).
- CWE, with rare values grouped.
- Vendor and product history known before the publication day: KEV listings in the previous two years, and CVEs in the previous year.
- Description length, five keyword flags (remote code execution, unauthenticated, command injection, authentication bypass, privilege escalation), and one text score.

The text score is a logistic regression on a frozen RoBERTa-base embedding of the cleaned description. Each description becomes 768 numbers: the mean of the last hidden state, excluding padding, L2-normalized, truncated at 512 tokens. The regression predicts listing within 90 days. The saved penalty is `C = 0.002`. The description is also cleaned of status tags and of sentences that say the flaw was already exploited. PCA of the same vectors is stored and is not a hazard input.

The saved bundle is `models/model1_scoring_bundle.pkl`, with `models/model1_features.json` and five LightGBM files. The saved settings are `num_leaves = 15`, `min_child_samples = 400`, and 100 rounds.

### Main result on the 2024 test

The comparison below is the structured-only hazard model on the 2024 test. PR-AUC intervals are 95% bootstrap intervals from 500 resamples. Recall and precision use a budget of **10 reviews per decision day**, fixed before looking at 2024. A ranking with no skill has a PR-AUC near the 0.23% base rate.

| Model | PR-AUC 7d | PR-AUC 30d | PR-AUC 90d | ROC-AUC 30d | Recall@10 | Precision@10 |
|---|---|---|---|---:|---:|---:|
| First-day EPSS | 0.002 [0.001, 0.002] | 0.002 [0.002, 0.003] | 0.003 [0.002, 0.003] | 0.446 | 6.8% | 0.17% |
| First-day EPSS + CVSS | 0.002 [0.001, 0.002] | 0.002 [0.002, 0.003] | 0.003 [0.002, 0.003] | 0.446 | 14.8% | 0.37% |
| First-day CVSS | 0.005 [0.003, 0.008] | 0.007 [0.005, 0.010] | 0.009 [0.007, 0.013] | 0.764 | 33.0% | 0.82% |
| Logistic regression | 0.011 [0.007, 0.017] | 0.006 [0.005, 0.008] | 0.009 [0.007, 0.011] | 0.791 | 38.6% | 0.97% |
| Hazard GBM, structured only | 0.038 [0.019, 0.092] | 0.072 [0.031, 0.133] | 0.066 [0.031, 0.121] | 0.901 | 50.0% | 1.25% |

Holding out first-day EPSS or first-day CVSS on the same 2024 rows, still at the 30-day horizon:

| Inputs | PR-AUC 30d | ROC-AUC 30d | Recall@10 | Precision@10 |
|---|---|---:|---:|---:|
| Both first-day EPSS and first-day CVSS | 0.072 [0.031, 0.133] | 0.901 | 50.0% | 1.25% |
| First-day CVSS, no EPSS | 0.080 [0.033, 0.148] | 0.897 | 45.5% | 1.14% |
| First-day EPSS, no CVSS | 0.024 [0.015, 0.044] | 0.859 | 40.9% | 1.02% |
| Neither first-day score | 0.021 [0.014, 0.040] | 0.856 | 43.2% | 1.08% |

Listings are rare, so a few CVEs move recall, and the PR-AUC intervals are wide. The dashboard’s saved timing model also includes the text score. The walk-forward grid and this bootstrap table were not rerun after that score was added, so the table above remains the interval-backed comparison.

### What moved the timing score

On the page, the drivers come from LightGBM `pred_contrib` on the first two windows (inside 30 days). Contributions are averaged across the five boosters, the two windows are added, and the top five features by absolute contribution are kept. They are reasons the early listing score moved. They are not percentage-point changes in the 30-day chance.

The notebook figures in `figures/` (`shap_beeswarm.png`, `shap_signed_mean.png`, and the waterfall plots) are the SHAP diagrams from the structured-only run.

## Temporal classification, still in progress

This part is still being worked on. It asks a different question from the 2024 listing forecast: whether the CVE is exploited, and which High, Moderate, or Low word to show. The page can display a provisional word from `Risk_scoring.py` while that work continues. The 2024 tables above are the result this report stands on.

`model2_classification.ipynb` compared logistic regression, random forest, and XGBoost on a random split. On that split XGBoost had the highest ROC-AUC.

| Model | ROC-AUC | Positive precision | Positive recall | Positive F1 | Accuracy |
|---|---:|---:|---:|---:|---:|
| Logistic regression | 0.798 | 0.013 | 0.696 | 0.026 | 0.775 |
| Random forest | 0.869 | 0.018 | 0.775 | 0.036 | 0.821 |
| XGBoost | 0.927 | 0.032 | 0.750 | 0.061 | 0.901 |

A random split mixes later CVEs into training. `Model2_Class_Temporal.ipynb` is the current attempt to retrain the same three models by publication year. That notebook is not finished as a reported result:

- Train: 2021–2024 (106,832 rows)
- Validation: 2025 (44,261 rows)
- Test: 2026 (87,790 rows, 217 exploited)

The positive rate on that test set is about 0.25%. Features are the publication-day fields only: reference count, CVSS, exploitability, impact, description length, first-day EPSS and its availability flag, CWE, and the CVSS vector categories. Vendor history, the RoBERTa text score, and the listing labels are not inputs. Numeric fields are median-imputed. Categories are one-hot encoded.

The latest run of that notebook, which is still being checked, ranks the random forest highest on the 2026 rows:

| Model | Validation ROC-AUC | Test ROC-AUC | Validation AP | Test AP |
|---|---:|---:|---:|---:|
| Logistic regression | 0.8271 | 0.7688 | 0.0502 | 0.0127 |
| Random forest | 0.8687 | 0.8293 | 0.0562 | 0.0164 |
| XGBoost | 0.8508 | 0.8059 | 0.0383 | 0.0131 |

The forest in that run is 300 trees, depth 15, minimum 5 rows per leaf, `class_weight="balanced"`, `random_state=42`. At a 0.5 cutoff on the 2026 rows it recalls 60% of exploited CVEs with precision about 0.01. A provisional page label uses the 90th and 50th percentiles of those scores: High at **55.62%** or more, Moderate from **22.50%** up to that line, and Low under **22.50%**. `Risk_scoring.py` reads `random_forest_model.joblib` and `results/random_forest_predictions.csv` for that label. `y30` is dropped and is never shown. Those bands and the 2026 table stay out of the 2024 result until this classification is finished.

## How the explanation is built

The opening paragraph is one explanation of why the CVE could be listed. It is allowed to use four kinds of material, and it is told not to name the sources. Asking the chatbot is how a reader learns where a number came from.

**Literature.** `literature/` is a small local corpus embedded with `all-MiniLM-L6-v2` (384 dimensions, 24 chunks). The sources are the CISA KEV catalog note, the CVSS v3.1 specification, Jacobs et al. on EPSS, Lundberg and Lee on SHAP, and two project notes on the hazard model and on classification. For a CVE, two queries are embedded: the description plus the publication-day fields, and the method terms. Up to six passages are returned, at most two per source. Cosine similarity only ranks passages. It is not a model input. Adding a paper means updating `literature/catalog.jsonl` and rebuilding the index with `literature/retrieve.py`. The next explanation then sees the new passages.

**Graph.** `cve_graph.py` reads a local Neo4j database named `cve` at `bolt://localhost:7687`. CVE nodes connect to CWE, vendor, product, and the CVSS vector nodes (severity, attack vector, complexity, privileges, user interaction, scope, and the three impacts). The page uses counts of other CVEs on the same product, from the same vendor, and with the same weakness. Listing flags stored on the CVE node stay out of the result and out of the writer’s packet. A CVE that was never loaded into Neo4j still scores. The explanation then has no connection counts.

**Writer.** The short paragraph and the chat replies use a local [Ollama](https://ollama.com) model, `llama3.1:8b`. If Ollama is not running, the four numbers still appear and the writing step reports that the writer is unavailable.

## Repository map

| Path | Role |
|---|---|
| `NewEDA.ipynb` | Shape, missingness, and plots for `project_dataset.csv` |
| `Model1_Transformer.ipynb` | Timing model, 2024 evaluation, SHAP, literature lookup, dashboard launch |
| `Model2_Class_Temporal.ipynb` | Temporal classification, still being worked on |
| `model2_classification.ipynb` | Earlier random-split comparison, part of the same unfinished classification work |
| `Risk_scoring.py` | Provisional risk word while temporal classification is in progress |
| `score_cve.py` | Publication-day record to risk word, timing chances, and drivers |
| `dashboard.py` | Streamlit page |
| `cve_graph.py` | Neo4j neighborhood for one CVE |
| `text_vectors.py`, `build_text_score.py` | RoBERTa vectors and the text-score refit |
| `literature/` | Notes, catalog, and MiniLM index |
| `models/` | Saved hazard bundle |
| `results/` | Saved classifier scores, including `random_forest_predictions.csv` |
| `figures/` | SHAP diagrams from the structured timing model |

The notebooks and the page run from this folder. Python 3.12 loads the saved timing model. The text-score pipeline, and the provisional forest from the classification work, were written with scikit-learn 1.6.1. `requirements.txt` pins scikit-learn to at least 1.4 and below 1.7. `project_paths.py` locates `data/`, `models/`, `results/`, and `figures/` from the project file, so the same folder works on another computer.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m streamlit run dashboard.py
```

On Windows, activate with `.venv\Scripts\activate`. On a Mac, if XGBoost fails to load with a message about `libomp.dylib`, install it with `brew install libomp` and open a new terminal. The page is at http://localhost:8501. `NewEDA.ipynb` reads the dataset. `Model1_Transformer.ipynb` trains the timing model, scores 2024, and can open the same page from its last cells. `Model2_Class_Temporal.ipynb` is the classification work still in progress. If port 8501 is already in use, the notebook cell only prints the URL. Neo4j Desktop should be running with the `cve` database on `bolt://localhost:7687`. Set `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, or `NEO4J_DATABASE` if those differ. When `NEO4J_PASSWORD` is unset, the reader connects without a password.

## Limits

- The timing event is rare. Half of the 2024 30-day listings, reviewed at 10 per day, is 44 CVEs, and precision at that budget is 1.25%. The forecast is a ranking aid for a reviewer, not a claim that a high chance means a listing is likely in absolute terms.
- The interval-backed timing table is the structured-only model. The file the dashboard loads also includes the text score.
- Temporal classification is still being worked on. Its 2026 scores and the provisional risk word are not the 2024 result.
- The literature index is a small local set of notes. It ranks passages. It does not retrain either model.
- The graph explains a CVE only when that CVE was loaded into the local database.
- The writer is instructed not to invent a score and not to treat a driver value as a change in percentage points. The scores on the page are the model outputs either way.

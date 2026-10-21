# CVE Early Warning: Model 1

CS668 Analytics Capstone, Pace University, Team 12 (Alexis Rivera, Yunus Emre Paksoy, Muhammad Ehtesham)

Model 1 forecasts, shortly after a vulnerability (CVE) is published, the chance that it will be added to CISA's Known Exploited Vulnerabilities (KEV) catalogue within 7, 30 and 90 days. It uses only information available on the decision day.

## How it works
1. A pretrained transformer (RoBERTa-base, through spaCy `en_core_web_trf`) reads each CVE description and turns it into 768 numbers, which are compressed into a text risk score or 16 PCA features.
2. These are combined with first-day EPSS, CVSS fields, the weakness type (CWE), the vendor's KEV listings in the past two years and a few keyword flags.
3. A discrete-time hazard (survival) model built on LightGBM predicts the chance of a KEV listing in each time window. The windows combine into three probabilities that always rise in order: P(7 days) ≤ P(30 days) ≤ P(90 days).
4. The model is developed on CVEs from November 2021 to December 2023, with settings chosen on three walk-forward validation blocks, and tested once on all CVEs published in 2024. At every stage it learns only from KEV listings that had already happened on its training date.

## Results on the 2024 test
Each day, the 10 CVEs with the highest 30-day forecast are flagged for review (3,296 flagged in the year).

| | Model 1 | Logistic regression | CVSS score | EPSS (first day) |
|---|---|---|---|---|
| CVEs listed in KEV within 30 days that were flagged (of 46) | 29 (63.0%) | 16 (34.8%) | 15 (32.6%) | 4 (8.7%) |
| Flagged CVEs per listed CVE found | 114 | 206 | 220 | 824 |
| 30-day PR-AUC | 0.033 | 0.003 | 0.005 | 0.006 |

The median warning time before the KEV listing was 7 days. Without EPSS and CVSS, the model still flags 48% of the CVEs listed within 30 days, against 30% for CVSS alone. Full results, limitations and next steps are in the last section of the notebook.

## Repository structure
```
test_models/Model1/
├── README.md                    this file
├── requirements.txt             Python packages
├── data/
│   ├── README.md                sources, columns and known gaps
│   ├── EDAFile_clean.parquet    cleaned CVE dataset (output of the EDA notebook)
│   ├── known_exploited_vulnerabilities.csv   CISA KEV catalogue
│   └── text_embeddings/         embedding cache (not in git, see its README)
├── notebooks/
│   └── Model1_Transformer.ipynb the full pipeline, with every step explained
├── models/                      trained model and predictions written by the notebook
│   ├── model1_hazard_lgbm_seed1.txt ... seed5.txt   the five averaged LightGBM models
│   ├── model1_scoring_bundle.pkl                    everything needed to score new CVEs
│   ├── model1_predictions.parquet                   forecasts for validation and test CVEs
│   ├── model1_text_models.pkl                       PCA and text risk-score model
│   └── model1_features.json                         features, settings and cutoffs
├── reports/
│   └── Model1_Transformer.html  the executed notebook, readable in a browser
└── docs/
    └── data_issues_for_team.md  open data issues for the merge and EDA
```

## How to run
1. Install the packages: `pip install -r requirements.txt`
2. Get the embedding cache: download `text_embeddings_cache.zip` from this repository's Releases page and unzip it into `data/text_embeddings/` (details in `data/text_embeddings/README.md`).
3. Open `notebooks/Model1_Transformer.ipynb` and run all cells. It reads from `data/` and writes to `models/`. A full run takes about 10 minutes on a laptop.

In Google Colab, upload the notebook, the two data files and the two cache files into one folder and run all cells. The first code cell checks that every file is present.

## Reproducibility
The notebook fixes all random seeds and runs LightGBM in deterministic mode, so the same inputs give the same tables. The saved model is reloaded at the end of the notebook and checked against the test forecasts.

## Data notice
This product uses data from the NVD API but is not endorsed or certified by the NVD. EPSS scores are published by FIRST.org. The KEV catalogue is published by CISA.

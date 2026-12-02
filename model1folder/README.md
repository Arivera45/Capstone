# Early warning for exploited vulnerabilities

Open this folder, install the packages once, then run the notebooks from this folder. The notebooks find `data/` and `models/` from the project file `project_paths.py`, so the same folder works on another computer.

## Setup

Python 3.11 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Windows, activate with `.venv\Scripts\activate`.

On a Mac, if XGBoost fails to load with a message about `libomp.dylib`, install it with `brew install libomp` and open a new terminal.

## What has to travel with the code

Copy the whole project folder. These files are required and are already in place:

| Folder | Files |
|---|---|
| `data/` | `project_dataset.csv`, `known_exploited_vulnerabilities.csv` |
| `models/` | the saved timing model (`model1_scoring_bundle.pkl`, the five LightGBM files, `model1_predictions.parquet`) |
| `results/` | `model2_xgboost.joblib` and `model2_xgboost_scores.csv` |
| `literature/` | the notes, `catalog.jsonl`, `chunks.jsonl`, and `embeddings.npy` |

`data/project_dataset.csv` is about 128 MB. GitHub rejects a single file that large, so send the folder as a zip (or another drive) rather than relying on a git clone to carry that file.

## Notebooks

Run them in any order. Each one locates the project folder by itself.

- `NewEDA.ipynb` reads `data/project_dataset.csv` and plots the file.
- `Model1_Transformer.ipynb` trains the 7-, 30-, and 90-day listing model and writes the saved model into `models/`. The description embedding is optional. If spaCy’s `en_core_web_trf` model is not installed, that notebook continues with the 25 structured features.
- `model2_classification.ipynb` trains the exploited-or-not classifier and writes `results/model2_xgboost.joblib` and `results/model2_xgboost_scores.csv`.

Figures are written to `figures/`.

## Dashboard

From this folder:

```bash
python -m streamlit run dashboard.py
```

The page is at http://localhost:8501. The short written summary uses a local [Ollama](https://ollama.com) model named `llama3.1:8b`. The risk word and the three listing chances are computed without it. If Ollama is not running, scoring still works and the summary step reports that the writer is unavailable.

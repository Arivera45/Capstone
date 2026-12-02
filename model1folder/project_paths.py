"""Folders for this project. Paths are relative to this file, not to one computer."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
MODELS = ROOT / "models"
RESULTS = ROOT / "results"
FIGURES = ROOT / "figures"
LITERATURE = ROOT / "literature"

for _folder in (DATA, MODELS, RESULTS, FIGURES):
    _folder.mkdir(parents=True, exist_ok=True)

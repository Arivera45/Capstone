from pathlib import Path

ROOT = Path(__file__).resolve().parent

RAW_DIR = ROOT / "data" / "raw"
PROCESSED_DIR = ROOT / "data" / "processed"

NVD_DIR = RAW_DIR / "NVD"
KEV_DIR = RAW_DIR / "KEV"
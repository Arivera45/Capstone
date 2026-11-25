import gzip
from pathlib import Path
from datetime import timedelta
import pandas as pd
from config import PROCESSED_DIR
# --------------------------
# Load datasets
# --------------------------

nvd = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\nvd_with_kev.csv"
)

epss_index = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\epss_date_index.csv"
)

nvd["published"] = pd.to_datetime(nvd["published"])
nvd["pub_date"] = pd.to_datetime(
    nvd["published"].dt.strftime("%Y-%m-%d")
)

epss_index["date"] = pd.to_datetime(epss_index["date"])

# Date -> filepath lookup
date_to_file = dict(
    zip(epss_index["date"], epss_index["file_path"])
)

# --------------------------
# Helper
# --------------------------

def load_epss_lookup(date):

    if date not in date_to_file:
        return {}

    file_path = date_to_file[date]

    with gzip.open(file_path, "rt") as f:

        first_line = f.readline()

        if first_line.startswith("#"):
            df = pd.read_csv(f)
        else:
            f.seek(0)
            df = pd.read_csv(f)

    return dict(zip(df["cve"], df["epss"]))

# --------------------------
# Process one day at a time
# --------------------------

results = []

unique_dates = sorted(nvd["pub_date"].unique())

print("Publication dates:", len(unique_dates))

for i, pub_date in enumerate(unique_dates, start=1):

    day1 = pd.Timestamp(pub_date)
    day7 = day1 + timedelta(days=7)
    day30 = day1 + timedelta(days=30)
    day90 = day1 + timedelta(days=90)

    lookup_d1 = load_epss_lookup(day1)
    lookup_d7 = load_epss_lookup(day7)
    lookup_d30 = load_epss_lookup(day30)
    lookup_d90 = load_epss_lookup(day90)

    subset = nvd[nvd["pub_date"] == pub_date].copy()

    subset["epss_d1"] = subset["cve_id"].map(lookup_d1)
    subset["epss_d7"] = subset["cve_id"].map(lookup_d7)
    subset["epss_d30"] = subset["cve_id"].map(lookup_d30)
    subset["epss_d90"] = subset["cve_id"].map(lookup_d90)

    results.append(subset)

    if i % 50 == 0:
        print(f"Processed {i}/{len(unique_dates)} dates")

# --------------------------
# Save
# --------------------------

master = pd.concat(results, ignore_index=True)

print("\nRows:", len(master))

master.to_csv(
    r"D:\ForCVEdataset\data\processed\master_dataset.csv",
    index=False
)

print("Saved master_dataset.csv")
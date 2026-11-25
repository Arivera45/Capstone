from pathlib import Path
from config import PROCESSED_DIR
import pandas as pd 

df = pd.read_csv(
    PROCESSED_DIR / "nvd_all_features.csv"
)

df["published"] = pd.to_datetime(df["published"])

cutoff = pd.Timestamp("2021-04-14")

filtered = df[df["published"] >= cutoff]

print("Original rows:", len(df))
print("Filtered rows:", len(filtered))

filtered.to_csv(
    PROCESSED_DIR / "nvd_filtered.csv",
    index=False
)

print("Saved filtered dataset")
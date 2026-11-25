import pandas as pd

# Load current final dataset
df = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\final_dataset.csv"
)

# ------------------------------------
# Create EPSS availability feature
# ------------------------------------

df["epss_available_day0"] = (
    df["epss_d1"].notna()
).astype(int)

# ------------------------------------
# Fill missing Day-0 EPSS with 0
# ------------------------------------

missing_before = df["epss_d1"].isna().sum()

df["epss_d1"] = df["epss_d1"].fillna(0)

missing_after = df["epss_d1"].isna().sum()

print("Missing EPSS before:", missing_before)
print("Missing EPSS after:", missing_after)

print("\nEPSS Availability Counts:")
print(df["epss_available_day0"].value_counts())

# ------------------------------------
# Save new version
# ------------------------------------

output_file = (
    r"D:\ForCVEdataset\data\processed\final_dataset_v2.csv"
)

df.to_csv(output_file, index=False)

print("\nRows:", len(df))
print("Columns:", len(df.columns))

print("\nSaved:")
print(output_file)
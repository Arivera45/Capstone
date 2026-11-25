import pandas as pd

# ==========================================
# Load Dataset
# ==========================================

df = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\final_dataset_v4.csv"
)

print("Original Shape:", df.shape)

# ==========================================
# Clean Vendor/Product
# ==========================================

for col in ["vendor", "product"]:

    df[col] = (
        df[col]
        .fillna("UNKNOWN")
        .replace("n/a", "UNKNOWN")
        .replace("None", "UNKNOWN")
    )

# ==========================================
# Clean CWE
# ==========================================

df["cwe"] = df["cwe"].fillna("UNKNOWN")

# ==========================================
# Fill Label Nulls
# ==========================================

label_cols = [
    "is_exploited",
    "kev_within_7_days",
    "kev_within_30_days",
    "kev_within_90_days"
]

for col in label_cols:
    df[col] = df[col].fillna(0).astype(int)

# ==========================================
# Remove columns we will not use
# ==========================================

columns_to_drop = [

    # target leakage
    "days_to_kev",

    # future EPSS information
    "epss_d7",
    "epss_d30",
    "epss_d90",

    # almost completely empty
    "vulnerabilityName"
]

df.drop(
    columns=columns_to_drop,
    errors="ignore",
    inplace=True
)

# ==========================================
# Report
# ==========================================

print("\nFinal Shape:", df.shape)

print("\nRemaining Nulls:")
print(
    df.isnull()
      .sum()
      .sort_values(ascending=False)
      .head(20)
)

# ==========================================
# Save
# ==========================================

output_file = (
    r"D:\ForCVEdataset\data\processed\project_dataset.csv"
)

df.to_csv(
    output_file,
    index=False
)

print("\nSaved:")
print(output_file)
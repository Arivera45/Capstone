import pandas as pd

# -----------------------------------
# Load datasets
# -----------------------------------

final_df = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\final_dataset_v2.csv"
)

eda_df = pd.read_parquet(
    r"D:\ForCVEdataset\data\processed\EDAFile.parquet"
)

# -----------------------------------
# Remove broken vendor/product cols
# -----------------------------------

final_df = final_df.drop(
    columns=["vendor", "product"],
    errors="ignore"
)

# -----------------------------------
# Keep only useful metadata
# -----------------------------------

eda_df = eda_df[
    [
        "cve_id",
        "vendor",
        "product",
        "vulnerabilityName"
    ]
]

# Remove duplicate CVEs
eda_df = eda_df.drop_duplicates(
    subset="cve_id"
)

# -----------------------------------
# Merge
# -----------------------------------

merged = final_df.merge(
    eda_df,
    on="cve_id",
    how="left"
)

# -----------------------------------
# Clean vendor
# -----------------------------------

merged["vendor"] = (
    merged["vendor"]
    .fillna("UNKNOWN")
    .replace("n/a", "UNKNOWN")
    .replace("None", "UNKNOWN")
)

# -----------------------------------
# Clean product
# -----------------------------------

merged["product"] = (
    merged["product"]
    .fillna("UNKNOWN")
    .replace("n/a", "UNKNOWN")
    .replace("None", "UNKNOWN")
)

# -----------------------------------
# Clean vulnerabilityName
# -----------------------------------

merged["vulnerabilityName"] = (
    merged["vulnerabilityName"]
    .fillna("UNKNOWN")
)

# -----------------------------------
# Report
# -----------------------------------

print("Rows:", len(merged))
print("Columns:", len(merged.columns))

print("\nVendor coverage:")
print(
    (merged["vendor"] != "UNKNOWN").sum()
)

print("\nProduct coverage:")
print(
    (merged["product"] != "UNKNOWN").sum()
)

print("\nVulnerability Name coverage:")
print(
    (merged["vulnerabilityName"] != "UNKNOWN").sum()
)

# -----------------------------------
# Save
# -----------------------------------

output_file = (
    r"D:\ForCVEdataset\data\processed\final_dataset_v4.csv"
)

merged.to_csv(
    output_file,
    index=False
)

print("\nSaved:")
print(output_file)
import pandas as pd

# Load NVD dataset
nvd = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\nvd_filtered.csv"
)

# Load KEV dataset
kev = pd.read_csv(
    r"D:\ForCVEdataset\data\raw\KEV\known_exploited_vulnerabilities.csv"
)

# Date conversions
nvd["published"] = pd.to_datetime(nvd["published"])
kev["dateAdded"] = pd.to_datetime(kev["dateAdded"])

# Merge
merged = nvd.merge(
    kev[["cveID", "dateAdded"]],
    left_on="cve_id",
    right_on="cveID",
    how="left"
)

# Exploited label
merged["is_exploited"] = merged["dateAdded"].notna().astype(int)

# Days until KEV (NaN if never exploited)
merged["days_to_kev"] = (
    merged["dateAdded"] - merged["published"]
).dt.days

# 7-day label
merged["kev_within_7_days"] = (
    merged["days_to_kev"] <= 7
).fillna(False).astype(int)

# 30-day label
merged["kev_within_30_days"] = (
    merged["days_to_kev"] <= 30
).fillna(False).astype(int)

# 90-day label
merged["kev_within_90_days"] = (
    merged["days_to_kev"] <= 90
).fillna(False).astype(int)

print("Total CVEs:", len(merged))
print("Exploited:", merged["is_exploited"].sum())

print("\nWithin 7 Days:")
print(merged["kev_within_7_days"].sum())

print("\nWithin 30 Days:")
print(merged["kev_within_30_days"].sum())

print("\nWithin 90 Days:")
print(merged["kev_within_90_days"].sum())

merged.to_csv(
    r"D:\ForCVEdataset\data\processed\nvd_with_kev.csv",
    index=False
)

print("\nSaved!")
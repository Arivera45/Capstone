import pandas as pd

# Complete NVD features
nvd = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\nvd_complete_features.csv"
)

# KEV labels
kev = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\nvd_with_kev.csv"
)

# EPSS columns
epss = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\master_dataset.csv"
)

# --------------------------
# Add KEV targets
# --------------------------

nvd = nvd.merge(
    kev[
        [
            "cve_id",
            "is_exploited",
            "days_to_kev",
            "kev_within_7_days",
            "kev_within_30_days",
            "kev_within_90_days"
        ]
    ],
    on="cve_id",
    how="left"
)

# --------------------------
# Add EPSS columns
# --------------------------

nvd = nvd.merge(
    epss[
        [
            "cve_id",
            "epss_d1",
            "epss_d7",
            "epss_d30",
            "epss_d90"
        ]
    ],
    on="cve_id",
    how="left"
)

print("Rows:", len(nvd))
print("Columns:", len(nvd.columns))

output_file = (
    r"D:\ForCVEdataset\data\processed"
    r"\final_dataset.csv"
)

nvd.to_csv(output_file, index=False)

print("\nSaved:")
print(output_file)
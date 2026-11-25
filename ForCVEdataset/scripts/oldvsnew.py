import pandas as pd

old = pd.read_parquet(
    r"D:\ForCVEdataset\data\processed\EDAFile.parquet"
)

new = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\project_dataset.csv"
)

print("=" * 60)
print("OLD PARQUET")
print("=" * 60)

print("Rows:", len(old))

if "kev_exploited" in old.columns:
    print("Exploited:",
          int(old["kev_exploited"].sum()))

if "exploited_7_day" in old.columns:
    print("Within 7 Days:",
          int(old["exploited_7_day"].sum()))

if "exploited_30_day" in old.columns:
    print("Within 30 Days:",
          int(old["exploited_30_day"].sum()))

print("\n")

print("=" * 60)
print("NEW DATASET")
print("=" * 60)

print("Rows:", len(new))

print("Exploited:",
      int(new["is_exploited"].sum()))

print("Within 7 Days:",
      int(new["kev_within_7_days"].sum()))

print("Within 30 Days:",
      int(new["kev_within_30_days"].sum()))

print("Within 90 Days:",
      int(new["kev_within_90_days"].sum()))

print("\n")

print("=" * 60)
print("MATCHING CVEs")
print("=" * 60)

matches = new["cve_id"].isin(
    set(old["cve_id"])
).sum()

print("Matching CVEs:", matches)
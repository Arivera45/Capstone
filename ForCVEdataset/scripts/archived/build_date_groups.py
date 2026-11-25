import pandas as pd

df = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\nvd_with_kev.csv"
)

df["published"] = pd.to_datetime(df["published"])

df["pub_date"] = df["published"].dt.strftime("%Y-%m-%d")

counts = (
    df.groupby("pub_date")
    .size()
    .reset_index(name="cve_count")
)

print(counts.head())
print()
print("Unique dates:", len(counts))

counts.to_csv(
    r"D:\ForCVEdataset\data\processed\publication_dates.csv",
    index=False
)
import pandas as pd

df = pd.read_csv(
    r"D:\ForCVEdataset\data\processed\project_dataset.csv"
)

df["published"] = pd.to_datetime(df["published"])

before_nov = df[
    df["published"] < "2021-11-03"
]

print("Rows before KEV launch:")
print(len(before_nov))

print("\nExploited before KEV launch:")
print(before_nov["is_exploited"].sum())

print("\nKEV within 7 days:")
print(before_nov["kev_within_7_days"].sum())

print("\nKEV within 30 days:")
print(before_nov["kev_within_30_days"].sum())

print("\nKEV within 90 days:")
print(before_nov["kev_within_90_days"].sum())
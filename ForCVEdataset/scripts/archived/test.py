import pandas as pd

eda = pd.read_parquet(
    r"D:\ForCVEdataset\data\processed\EDAFile.parquet"
)

print(
    eda["knownRansomwareCampaignUse"]
    .value_counts(dropna=False)
)
import pandas as pd

FILE = (
    r"D:\ForCVEdataset\data\processed\final_dataset_v2.csv"
)

print("Loading dataset...\n")

df = pd.read_csv(FILE)

# ==========================================================
# BASIC INFO
# ==========================================================

print("=" * 70)
print("DATASET SIZE")
print("=" * 70)

print(f"Rows:    {len(df):,}")
print(f"Columns: {len(df.columns)}")

# ==========================================================
# FEATURES
# ==========================================================

print("\n" + "=" * 70)
print("FEATURES")
print("=" * 70)

for i, col in enumerate(df.columns, start=1):
    print(f"{i:02d}. {col}")

# ==========================================================
# DATA TYPES
# ==========================================================

print("\n" + "=" * 70)
print("DATA TYPES")
print("=" * 70)

print(df.dtypes)

# ==========================================================
# NULL VALUES
# ==========================================================

print("\n" + "=" * 70)
print("NULL VALUES")
print("=" * 70)

nulls = df.isnull().sum()

null_report = pd.DataFrame({
    "column": nulls.index,
    "null_count": nulls.values,
    "null_percent": (
        (nulls.values / len(df)) * 100
    ).round(2)
})

null_report = (
    null_report
    .sort_values(
        "null_count",
        ascending=False
    )
)

print(null_report.to_string(index=False))

# ==========================================================
# KEV LABELS
# ==========================================================

print("\n" + "=" * 70)
print("KEV LABELS")
print("=" * 70)

for col in [
    "is_exploited",
    "kev_within_7_days",
    "kev_within_30_days",
    "kev_within_90_days"
]:

    if col in df.columns:

        print(
            f"{col}: "
            f"{int(df[col].fillna(0).sum()):,}"
        )

# ==========================================================
# EPSS FEATURES
# ==========================================================

print("\n" + "=" * 70)
print("EPSS FEATURES")
print("=" * 70)

for col in [
    "epss_d1",
    "epss_d7",
    "epss_d30",
    "epss_d90"
]:

    if col in df.columns:

        print(f"\n{col}")
        print(df[col].describe())

# ==========================================================
# TEXT FEATURES
# ==========================================================

if "description_length" in df.columns:

    print("\n" + "=" * 70)
    print("DESCRIPTION LENGTH")
    print("=" * 70)

    print(df["description_length"].describe())

# ==================================
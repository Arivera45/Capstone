# EPSS streaming script: go through many months of daily files without running out of memory.
# Runtime is roughly 1 to 1.5 seconds per day (mostly the download), so 13 to 18 minutes for two years.
# Memory stays under about 400 MB. Output: one small parquet file per month plus the final table.
# Until NVD publication dates are available, 'first_seen' (the first day a CVE appears in EPSS)
# stands in for Day 0. Swap in the NVD dates later and compare the two.
# Reads one daily file at a time, keeps only the rows we need, saves one small file per month.
import os, io, re, sys, gzip, time, datetime as dt
import pandas as pd
import requests

# Study period (EPSS v3). Set END about 33 days after the last day you study, so CVEs that
# first appear near the end still get a Day 30 score. Rows with first_seen after your study
# end date can be dropped afterwards.
START, END, LABEL = "2023-03-07", "2025-03-16", "v3"
# Optional: run from the command line with a period and a label, for example
#   python epss_stream.py 2025-03-17 2026-06-14 v4
if len(sys.argv) >= 3 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", sys.argv[1]):
    START, END = sys.argv[1], sys.argv[2]
    LABEL = sys.argv[3] if len(sys.argv) >= 4 else f"{START}_{END}"
AGES = [0, 7, 30]                          # days after a CVE first appears in EPSS
KEEP_UP_TO = max(AGES) + 3                 # keep a few extra days in case a daily file is missing
OUT_DIR = f"epss_snapshots_{LABEL}"        # one parquet file per month is saved here (one folder per run)
URL = "https://raw.githubusercontent.com/empiricalsec/epss_scores/main/{y}/epss_scores-{d}.csv.gz"
os.makedirs(OUT_DIR, exist_ok=True)

def load_day(day, tries=4):
    # Download one daily file. Returns (DataFrame, model_version) or (None, None) if that day is missing.
    for attempt in range(tries):
        try:
            r = requests.get(URL.format(y=day[:4], d=day), timeout=60)
            if r.status_code == 404:
                return None, None
            r.raise_for_status()
            break
        except requests.RequestException as err:
            print(f"  {day}: {type(err).__name__}, trying again", flush=True)
            time.sleep(3 * (attempt + 1))
    else:
        raise RuntimeError(f"could not download {day}")
    text = gzip.decompress(r.content).decode("utf-8")
    m = re.search(r"model_version:(v[\d.]+)", text[:200])
    df = pd.read_csv(io.StringIO(text), comment="#", dtype={"epss": "float32", "percentile": "float32"})
    return df, (m.group(1) if m else "v1")

# CVEs that already exist on the day before START are 'old': we do not know when they first appeared.
def baseline(start):
    # The file just before START tells us which CVEs already existed. If the archive has no
    # earlier file (START is its first day, 2021-04-14), START itself becomes the baseline
    # and the loop begins the day after.
    d = dt.date.fromisoformat(start)
    for k in range(1, 6):
        df, _ = load_day((d - dt.timedelta(days=k)).isoformat())
        if df is not None:
            return df, start
    df, _ = load_day(start)
    return df, (d + dt.timedelta(days=1)).isoformat()

prev, LOOP_START = baseline(START)
OLD = pd.Timestamp("1900-01-01")                      # marker: CVE existed before the study period
first_seen = pd.Series(OLD, index=pd.Index(prev["cve"]), dtype="datetime64[ns]")
del prev

days = pd.date_range(LOOP_START, END, freq="D").date
month_rows, current_month = [], None
for d in days:
    day = d.isoformat()
    month = day[:7]
    if month != current_month:                       # save the finished month, start a new one
        if month_rows:
            pd.concat(month_rows).to_parquet(f"{OUT_DIR}/epss_{current_month}.parquet", index=False)
        month_rows, current_month = [], month
    df, version = load_day(day)
    if df is None:
        print("missing day, skipped:", day)
        continue
    today = pd.Timestamp(d)
    fs = first_seen.reindex(df["cve"])               # fast lookup; NaT = never seen before
    new = df["cve"][fs.isna().values]
    if len(new):                                     # remember the first day each new CVE appears
        first_seen = pd.concat([first_seen, pd.Series(today, index=pd.Index(new), dtype="datetime64[ns]")])
        fs = first_seen.reindex(df["cve"])
    age = pd.Series((today - fs).dt.days.values, index=df.index)
    keep = df[age.le(KEEP_UP_TO)].copy()
    keep["date"] = day
    keep["age_days"] = age[keep.index].astype(int)
    keep["model_version"] = version
    month_rows.append(keep)
    if d.day == 1:
        print(f"{day}: {len(df):,} rows in file, {len(new):,} new CVEs today, kept {len(keep):,}")
if month_rows:
    pd.concat(month_rows).to_parquet(f"{OUT_DIR}/epss_{current_month}.parquet", index=False)


# Version tags in the file header -> short names
VERSION_NAMES = {"v2022.01.01": "v2", "v2023.03.01": "v3", "v2025.03.14": "v4", "v2026.06.15": "v5"}
FULL_WINDOW_LAST_DAY0 = (dt.date.fromisoformat(END) - dt.timedelta(days=30))

def tidy(t):
    # Rename to the team's column names and add helper columns.
    t = t.rename(columns={"first_seen": "epss_first_seen"})
    for a in AGES:
        t = t.rename(columns={f"percentile_day{a}": f"epss_pct_day{a}",
                              f"model_version_day{a}": f"epss_version_day{a}",
                              f"age_days_day{a}": f"epss_age_day{a}"})
        t[f"epss_version_day{a}"] = t[f"epss_version_day{a}"].map(VERSION_NAMES).fillna(t[f"epss_version_day{a}"])
    fs = pd.to_datetime(t["epss_first_seen"])
    t["cve_id_year"] = t["cve"].str[4:8].astype(int)
    # Old CVE IDs that EPSS only started scoring now (back-fills), not newly published CVEs
    t["likely_new_cve"] = t["cve_id_year"] >= fs.dt.year - 1
    # Day 30 falls inside the study period, so all three snapshots come from one version
    t["full_30_day_window"] = fs.dt.date <= FULL_WINDOW_LAST_DAY0
    t["epss_first_seen"] = fs.dt.date.astype(str)
    order = ["cve", "epss_first_seen", "cve_id_year", "likely_new_cve", "full_30_day_window"]
    for a in AGES:
        order += [f"epss_day{a}", f"epss_pct_day{a}", f"epss_version_day{a}"]
        if a != 0:   # Day 0 is always taken on epss_first_seen, so its age is always 0 and not kept
            order.append(f"epss_age_day{a}")
    return t[order]

# Build the Day 0 / Day 7 / Day 30 table from the saved monthly files
import glob
allrows = pd.concat(pd.read_parquet(f) for f in sorted(glob.glob(f"{OUT_DIR}/*.parquet")))
snap = []
for a in AGES:
    # exact age, or the next available day if that day's file was missing
    s = (allrows[allrows.age_days >= a].sort_values("age_days")
         .groupby("cve").first()[["age_days", "epss", "percentile", "model_version"]])
    s = s[s.age_days <= a + 3]
    s.columns = [f"{c}_day{a}" for c in s.columns]
    snap.append(s)
snapshots = pd.concat(snap, axis=1).reset_index()
snapshots["first_seen"] = first_seen.reindex(snapshots["cve"]).dt.date.values
snapshots = tidy(snapshots)
snapshots.to_parquet(f"epss_day0_7_30_{LABEL}.parquet", index=False)
snapshots.to_csv(f"epss_day0_7_30_{LABEL}.csv", index=False)
print(f"\nDay 0/7/30 table: {len(snapshots):,} CVEs -> saved to epss_day0_7_30_{LABEL}.parquet and .csv")
print(snapshots.head(10).to_string(index=False))

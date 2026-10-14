# EPSS Day 0 / Day 7 / Day 30 dataset (v1 to v5 combined)

`epss_day0_7_30_combined.csv.gz` stacks the five EPSS model-version files into one table. It keeps only the usable rows: CVEs that were new when EPSS first scored them (`likely_new_cve == True`) and that have a full 30-day window inside their version (`full_30_day_window == True`).

Load it in pandas (no need to unzip):

```python
import pandas as pd
df = pd.read_csv("epss/epss_day0_7_30_combined.csv.gz")
train = df[df["split"] == "train"]
test = df[df["split"] == "test"]
```

## Rows per version

| Version | Period | Rows | Split | Notes |
|---|---|---|---|---|
| v1 | Apr 2021 to Feb 2022 | 14,839 | `optional` | 5,579 rows have no percentile, so use only the probability or leave v1 out |
| v2 | Feb 2022 to Mar 2023 | 25,263 | `train` | |
| v3 | Mar 2023 to Mar 2025 | 67,010 | `train` | |
| v4 | Mar 2025 to Jun 2026 | 58,491 | `test` | |
| v5 | Jun 2026 to Oct 2026 | 27,368 | `final_check` | Many CVEs are too new to know yet whether they got exploited |
| Total | | 192,971 | | |

One CVE per row. CVE-2022-20531 appeared in both v2 and v3 (it left EPSS and came back), so only its first appearance (v2) is kept. That is why v3 has 67,010 rows here instead of 67,011.

## Columns

| Column | Meaning |
|---|---|
| `cve` | CVE ID, the key for joining with NVD, KEV and EUVD |
| `epss_version` | EPSS model version live when the CVE was first scored (v1 to v5). Every score in the row comes from this version |
| `split` | `optional`, `train`, `test` or `final_check` (see table above) |
| `epss_first_seen` | First day the CVE appears in EPSS (stand-in for Day 0 until NVD publication dates are joined) |
| `cve_id_year` | Year in the CVE ID |
| `epss_day0`, `epss_day7`, `epss_day30` | EPSS probability (0 to 1) of exploitation in the next 30 days, as published that day |
| `epss_pct_day0`, `epss_pct_day7`, `epss_pct_day30` | EPSS percentile that day |
| `epss_age_day0`, `epss_age_day7`, `epss_age_day30` | Days after `epss_first_seen` the value was taken. Normally 0, 7 and 30; up to 3 more when a daily file is missing from the archive |

Columns dropped from the original five files because they carry no information after filtering: `likely_new_cve` and `full_30_day_window` (always True), and `epss_version_day0/7/30` (always equal to `epss_version`).

## Rules for using it

1. Do not compare raw scores across versions. Each model change re-scores every CVE, so build features within one version and keep `epss_version` as a column.
2. Use the percentile (`epss_pct_*`) as the model feature and the probability (`epss_day*`) for the EPSS baseline and the Brier score.
3. Missing values: 433 rows have no Day 30 score and 328 have no Day 7 score, mostly CVEs that EPSS stopped scoring (for example, rejected CVEs). Percentiles are also empty for the early v1 rows.
4. No hindsight. Every value is the score published on that day; do not replace them with today's EPSS scores.

## Source and rebuild

Built from the daily EPSS archive `empiricalsec/epss_scores` with `epss_stream.py` (in this folder), then stacked and filtered. To rebuild one version file:

```
python epss/epss_stream.py 2025-03-17 2026-06-14 v4
```

Version periods: v1 2021-04-14 to 2022-02-03, v2 2022-02-04 to 2023-03-06, v3 2023-03-07 to 2025-03-16, v4 2025-03-17 to 2026-06-14, v5 2026-06-15 onward.

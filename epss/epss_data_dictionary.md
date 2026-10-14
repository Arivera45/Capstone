# EPSS Day 0 / Day 7 / Day 30 tables

Five files, one per EPSS model version. Each comes as Parquet and as CSV (same data).
Built with `scripts/epss_stream.py` on 7 October 2026 from the daily EPSS archive `empiricalsec/epss_scores`.

| File | EPSS version | CVEs first seen | Rows | Likely new CVEs with a full 30-day window | Role in our study |
|---|---|---|---|---|---|
| `epss_day0_7_30_v1` | v1 | 15 Apr 2021 to 3 Feb 2022 | 16,210 | 14,839 | Not used in main study |
| `epss_day0_7_30_v2` | v2 | 4 Feb 2022 to 6 Mar 2023 | 116,094 | 25,263 | Not used in main study |
| `epss_day0_7_30_v3` | v3 | 7 Mar 2023 to 16 Mar 2025 | 86,182 | 67,011 | Main study: train and test |
| `epss_day0_7_30_v4` | v4 | 17 Mar 2025 to 14 Jun 2026 | 71,173 | 58,491 | Check: repeat the study |
| `epss_day0_7_30_v5` | v5 | 15 Jun 2026 to 6 Oct 2026 | 42,432 | 27,368 | Too new: future work |

Each CVE sits in the file of the version that was live when EPSS first scored it. Every value inside a file comes from that file's version. A few CVEs (140 in total) dropped out of EPSS and came back under a later version, so they appear in two files; when stacking the files, keep the earliest row for each CVE. Day 7 and Day 30 values that would fall after the end of the version are left empty, so no row mixes two versions.

## What a row means

Each row is a CVE that EPSS started scoring during the version's period. We keep its EPSS values on the first day it appeared (Day 0), 7 days later and 30 days later. Until we have NVD publication dates, Day 0 is `epss_first_seen`.

## Columns (the same in all five files)

| Column | Meaning |
|---|---|
| `cve` | CVE ID, the key for joining with every other dataset |
| `epss_first_seen` | First day the CVE appears in EPSS (stand-in for Day 0) |
| `cve_id_year` | Year in the CVE ID |
| `likely_new_cve` | True if the ID year is the same as or one year before `epss_first_seen`. False means an old CVE that EPSS only started scoring then |
| `full_30_day_window` | True if Day 30 still falls inside the version's period |
| `epss_day0`, `epss_day7`, `epss_day30` | EPSS probability (0 to 1) of exploitation in the next 30 days, as published that day |
| `epss_pct_day0`, `epss_pct_day7`, `epss_pct_day30` | EPSS percentile that day (share of all CVEs that scored lower) |
| `epss_version_day0`, `_day7`, `_day30` | Model version that produced the score (always the file's version) |
| `epss_age_day7`, `epss_age_day30` | Days after `epss_first_seen` the Day 7 or Day 30 value was actually taken. Normally 7 and 30; up to 3 days more when that day's file is missing from the archive (275 Day 7 values and 375 Day 30 values). There is no `epss_age_day0`: Day 0 is always taken on `epss_first_seen` |

## Things to know before using them

1. **Never compare raw scores across files.** Each model change re-scores every CVE, so a 0.3 in v3 does not mean the same as a 0.3 in v4. Compare and build features within one version, and keep the version column if files are stacked together.
2. **Percentile for the model, probability for the baseline.** Percentile (`epss_pct_*`) is the model feature. Probability (`epss_day*`) is for the EPSS baseline, including the Brier score.
3. **Old CVEs added in bulk.** When v2 started (4 Feb 2022), EPSS began scoring every CVE back to 1999, so about 89,000 old CVEs appear in the v2 file as if they were new. In v3, 11,870 old CVEs were added on 8 Feb 2024. Use `likely_new_cve`, or better the NVD publication date once it is joined.
4. **v1 gaps.** v1 only scored CVEs from 2017 onward, and files before about October 2021 have no percentile column, so `epss_pct_*` is empty for 5,655 early v1 rows.
5. **v5 is still growing.** Recent v5 CVEs have no Day 30 value yet, and most have not had time to be exploited.
6. **No hindsight.** Every value is the score published on that day. Do not replace them with today's EPSS scores.
7. **Late Day 7 / Day 30 values.** Where `epss_age_day7 > 7` or `epss_age_day30 > 30`, the value comes from a later day because the exact day's file is missing. For a strict point-in-time study, set those values to empty and keep the row (its Day 0 value is still correct).

Recommended starting filter for each file: `likely_new_cve == True and full_30_day_window == True`.

## How to rebuild a file

```
python scripts/epss_stream.py 2025-03-17 2026-06-14 v4
```
The three arguments are the first day, the last day and a label for the output files. Version periods: v1 2021-04-14 to 2022-02-03, v2 2022-02-04 to 2023-03-06, v3 2023-03-07 to 2025-03-16, v4 2025-03-17 to 2026-06-14, v5 2026-06-15 onward. A two-year period takes about 15 minutes. The large intermediate folders (`epss_snapshots_*`, `epss_raw_cache/`) stay on your machine and are not uploaded.

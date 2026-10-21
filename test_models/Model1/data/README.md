# Data

| File | Size | What it is | Source |
|---|---|---|---|
| `EDAFile_clean.parquet` | 23.6 MB | One row per CVE (137,566 CVEs published from January 2020 to October 2026), 36 columns: description, CWE, vendor and product, CVSS fields, EPSS on Day 0, 7 and 30, KEV listing date and the exploitation labels | Output of the team's EDA notebook, built from the merged dataset |
| `known_exploited_vulnerabilities.csv` | 1.0 MB | CISA's Known Exploited Vulnerabilities catalogue, 1,728 entries, last entry added 27 September 2026 | cisa.gov/known-exploited-vulnerabilities-catalog |
| `text_embeddings/` | about 130 MB, not in git | Cached RoBERTa embeddings of the descriptions | Computed by the notebook; see `text_embeddings/README.md` |

## How `EDAFile_clean.parquet` was made
The merged file combines NVD (descriptions, CVSS, CWE), the CVE List and CISA Vulnrichment (vendor and product), EPSS versions 1 to 5 (FIRST.org) and the CISA KEV catalogue. The EDA notebook then:

- removes rejected or reserved CVE IDs (no description) and a duplicate ID column;
- rebuilds the exploitation labels from calendar dates and adds the 90-day label;
- marks which labels are complete (`label_ok_7`, `label_ok_30`, `label_ok_90`);
- turns placeholder vendor and product values ("n/a", "Unknown") into missing values;
- drops today's EPSS score, which already reflects later exploitation;
- adds `kev_before_epss`, true when the CVE was already in KEV on the day EPSS first scored it.

## Columns
| Group | Columns |
|---|---|
| Identity and text | `cve_id`, `published`, `description` |
| Weakness and product | `cwe_id`, `vendor`, `product` |
| CVSS | `cvss_score`, `severity`, `attack_vector`, `attack_complexity`, `privileges_required`, `user_interaction`, `scope` |
| KEV (outcome, never a feature) | `kev_exploited`, `dateAdded`, `knownRansomwareCampaignUse`, `vulnerabilityName`, `days_to_kev`, `kev_before_epss` |
| Labels (outcome, never a feature) | `exploited_1_day`, `exploited_7_day`, `exploited_30_day`, `exploited_90_day`, `label_ok_7`, `label_ok_30`, `label_ok_90` |
| EPSS | `epss_first_seen`, `epss_version_day0`, `epss_day0`, `epss_pct_day0` (features); `epss_day7`, `epss_pct_day7`, `epss_day30`, `epss_pct_day30` (later snapshots, never features); `likely_new_cve`, `full_30_day_window` |

## Known gaps
- Most CVEs from 2025 and 2026 are missing from the merged file, so Model 1 is tested on 2024 only.
- Vendor is missing for about 31% of CVEs, CWE for about 46% and CVSS for about 45%.
- Descriptions and CVSS values are the versions available when the data was collected, not necessarily the versions on the day each CVE was published.

## Notices
This product uses data from the NVD API but is not endorsed or certified by the NVD. EPSS scores are published by FIRST.org (first.org/epss). The KEV catalogue is published by CISA.

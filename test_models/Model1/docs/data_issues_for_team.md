# Data issues found while checking Model 1

1. Vendor is missing for 31% of CVEs (53% in 2021, 20% in 2024), including many Android CVEs. Vendor history is one of our strongest features. Can we fill the vendor from NVD's CPE / affected-product data?
2. CWE is missing for 46% of CVEs and CVSS for 45%. Vulnrichment or NVD may fill some of these.
3. Most 2025 and 2026 CVEs are still missing from the merged file, so we can only test on 2024. This is the top priority before Draft 1.
4. Good news: every KEV label in the merged file matches CISA's official catalogue exactly (1,728 entries), and there are no duplicate CVEs.
5. For your information: EPSS scores some CVEs in late batches (for example about 600 CVEs from May 2024 were first scored on 14 Feb 2025). This is in EPSS's own data, not a merge error. The model now handles it.
6. Model 1 also needs `known_exploited_vulnerabilities.csv` (CISA's KEV catalogue, from cisa.gov). It is in `data/` next to `EDAFile_clean.parquet`. Download a fresh copy before the 2025-2026 rerun.
7. This repository holds the current version of Model 1. Please pull before changing anything, and do not edit older copies.

import json
import pandas as pd
from pathlib import Path

# Folder containing the NVD JSON files
nvd_folder = Path(r"D:\ForCVEdataset\data\raw\NVD")

rows = []

for json_file in sorted(nvd_folder.glob("nvdcve-2.0-*.json")):

    print(f"Processing {json_file.name}")

    with open(json_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    for vuln in data["vulnerabilities"]:

        cve = vuln["cve"]

        # Skip CVEs without CVSS v3.1 metrics
        if "cvssMetricV31" not in cve.get("metrics", {}):
            continue

        try:
            metric = cve["metrics"]["cvssMetricV31"][0]
            cvss = metric["cvssData"]

            rows.append({
                "cve_id": cve["id"],
                "published": cve["published"],
                "cvss_score": cvss.get("baseScore"),
                "severity": cvss.get("baseSeverity"),
                "attack_vector": cvss.get("attackVector"),
                "attack_complexity": cvss.get("attackComplexity"),
                "privileges_required": cvss.get("privilegesRequired"),
                "user_interaction": cvss.get("userInteraction"),
                "scope": cvss.get("scope"),
                "confidentiality": cvss.get("confidentialityImpact"),
                "integrity": cvss.get("integrityImpact"),
                "availability": cvss.get("availabilityImpact"),
                "exploitability_score": metric.get("exploitabilityScore"),
                "impact_score": metric.get("impactScore")
            })

        except Exception:
            continue

df = pd.DataFrame(rows)

print("\nFirst 5 Rows:")
print(df.head())

print("\nTotal Rows:", len(df))

output_file = r"D:\ForCVEdataset\data\processed\nvd_all_features.csv"

df.to_csv(output_file, index=False)

print(f"\nSaved to:\n{output_file}")
import json
import pandas as pd
from pathlib import Path

nvd_folder = Path(
    r"D:\ForCVEdataset\data\raw\NVD"
)

rows = []

for json_file in sorted(
    nvd_folder.glob("nvdcve-2.0-*.json")
):

    print(f"Processing {json_file.name}")

    with open(
        json_file,
        "r",
        encoding="utf-8"
    ) as f:

        data = json.load(f)

    for vuln in data["vulnerabilities"]:

        cve = vuln["cve"]

        if "cvssMetricV31" not in cve.get("metrics", {}):
            continue

        try:

            metric = cve["metrics"]["cvssMetricV31"][0]
            cvss = metric["cvssData"]

            # ------------------
            # DESCRIPTION
            # ------------------

            description = ""

            for desc in cve.get(
                "descriptions",
                []
            ):
                if desc.get("lang") == "en":
                    description = desc.get(
                        "value",
                        ""
                    )
                    break

            # ------------------
            # CWE
            # ------------------

            cwe = None

            weaknesses = cve.get(
                "weaknesses",
                []
            )

            if weaknesses:

                for w in weaknesses:

                    for d in w.get(
                        "description",
                        []
                    ):
                        if d.get("lang") == "en":
                            cwe = d.get(
                                "value"
                            )
                            break

                    if cwe:
                        break

            # ------------------
            # PRODUCTS / VENDOR
            # ------------------

            vendor = None
            product = None

            affected = cve.get(
                "affected",
                []
            )

            if affected:
                vendor = affected[0].get(
                    "vendor"
                )

                product = affected[0].get(
                    "product"
                )

            # ------------------
            # REFERENCES
            # ------------------

            reference_count = len(
                cve.get("references", [])
            )

            rows.append({

                "cve_id":
                    cve["id"],

                "published":
                    cve["published"],

                "description":
                    description,

                "cwe":
                    cwe,

                "vendor":
                    vendor,

                "product":
                    product,

                "reference_count":
                    reference_count,

                "cvss_score":
                    cvss.get("baseScore"),

                "severity":
                    cvss.get("baseSeverity"),

                "attack_vector":
                    cvss.get("attackVector"),

                "attack_complexity":
                    cvss.get(
                        "attackComplexity"
                    ),

                "privileges_required":
                    cvss.get(
                        "privilegesRequired"
                    ),

                "user_interaction":
                    cvss.get(
                        "userInteraction"
                    ),

                "scope":
                    cvss.get("scope"),

                "confidentiality":
                    cvss.get(
                        "confidentialityImpact"
                    ),

                "integrity":
                    cvss.get(
                        "integrityImpact"
                    ),

                "availability":
                    cvss.get(
                        "availabilityImpact"
                    ),

                "exploitability_score":
                    metric.get(
                        "exploitabilityScore"
                    ),

                "impact_score":
                    metric.get(
                        "impactScore"
                    ),

                "description_length":
                    len(description)
            })

        except Exception:
            continue

df = pd.DataFrame(rows)

print()
print("Rows:", len(df))
print("Columns:", len(df.columns))

output_file = (
    r"D:\ForCVEdataset\data\processed"
    r"\nvd_complete_features.csv"
)

df.to_csv(
    output_file,
    index=False
)

print("\nSaved:")
print(output_file)
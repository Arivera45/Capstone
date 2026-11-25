import json
from pprint import pprint

file_path = r"D:\ForCVEdataset\data\raw\NVD\nvdcve-2.0-2024.json"

with open(file_path, "r", encoding="utf-8") as f:
    data = json.load(f)

for vuln in data["vulnerabilities"]:

    cve = vuln["cve"]

    if "affected" in cve:

        print("\nCVE:", cve["id"])

        pprint(cve["affected"][0])

        break
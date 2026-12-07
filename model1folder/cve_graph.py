"""Read one CVE from the Neo4j database named cve.

The page uses the relationships created in Neo4j Desktop. Listing flags stored
on the CVE node stay out of this result.
"""

from __future__ import annotations

import os

URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
USER = os.environ.get("NEO4J_USER", "neo4j")
PASSWORD = os.environ.get("NEO4J_PASSWORD", "")
DATABASE = os.environ.get("NEO4J_DATABASE", "cve")

_VALUE = """
coalesce(
  node.cwe, node.vendor, node.product, node.severity, node.attack_vector,
  node.attack_complexity, node.privileges_required, node.user_interaction,
  node.scope, node.confidentiality, node.integrity, node.availability
)
"""

NEIGHBORS = f"""
MATCH (c:CVE {{cve_id: $cve_id}})
CALL (c) {{
  OPTIONAL MATCH (c)-[rel]->(node)
  RETURN collect(DISTINCT {{
    relationship: type(rel),
    kind: head(labels(node)),
    value: {_VALUE}
  }}) AS links
}}
CALL (c) {{
  OPTIONAL MATCH (c)-[:AFFECTS]->(product:Product)-[:MADE_BY]->(vendor:Vendor)
  RETURN collect(DISTINCT {{product: product.product, vendor: vendor.vendor}}) AS products
}}
CALL (c) {{
  OPTIONAL MATCH (c)-[:CLASSIFIED_AS]->(cwe:CWE)
  RETURN collect(DISTINCT cwe.cwe) AS cwes
}}
RETURN links, products, cwes
"""

COUNTS = """
MATCH (c:CVE {cve_id: $cve_id})
CALL (c) {
  OPTIONAL MATCH (c)-[:AFFECTS]->(product:Product)<-[:AFFECTS]-(other:CVE)
  WHERE other <> c
  RETURN count(DISTINCT other) AS same_product
}
CALL (c) {
  OPTIONAL MATCH (c)-[:AFFECTS]->(:Product)-[:MADE_BY]->(vendor:Vendor)
                 <-[:MADE_BY]-(:Product)<-[:AFFECTS]-(other:CVE)
  WHERE other <> c
  RETURN count(DISTINCT other) AS same_vendor
}
CALL (c) {
  OPTIONAL MATCH (c)-[:CLASSIFIED_AS]->(cwe:CWE)<-[:CLASSIFIED_AS]-(other:CVE)
  WHERE other <> c
  RETURN count(DISTINCT other) AS same_cwe
}
RETURN same_product, same_vendor, same_cwe
"""

RELATED = """
MATCH (c:CVE {cve_id: $cve_id})-[:AFFECTS]->(product:Product)<-[:AFFECTS]-(other:CVE)
WHERE other <> c
RETURN DISTINCT other.cve_id AS cve_id, other.published AS published, product.product AS product
ORDER BY published DESC
LIMIT 8
"""

def _connect(password=None):
    from neo4j import GraphDatabase

    password = password or PASSWORD
    # The local Desktop database listens only on this machine and does not require a password.
    if password:
        return GraphDatabase.driver(URI, auth=(USER, password), connection_timeout=3)
    return GraphDatabase.driver(URI, connection_timeout=3)


def _clean_links(links):
    rows = []
    for link in links or []:
        if not link or not link.get("relationship"):
            continue
        rows.append({
            "relationship": link["relationship"],
            "kind": link.get("kind"),
            "value": None if link.get("value") is None else str(link["value"]),
        })
    rows.sort(key=lambda row: (row["relationship"], row["value"] or ""))
    return rows


def neighborhood(cve_id, password=None):
    """Relationships, shared counts, and a few other CVEs on the same product."""
    key = str(cve_id or "").upper()
    if not key:
        return {"found": False, "error": "No CVE id."}
    driver = None
    try:
        driver = _connect(password or PASSWORD)
        with driver.session(database=DATABASE) as session:
            row = session.run(NEIGHBORS, cve_id=key, timeout=8).single()
            if row is None:
                return {"found": False, "cve_id": key, "database": DATABASE}
            try:
                counts = session.run(COUNTS, cve_id=key, timeout=20).single()
            except Exception:
                counts = None
            try:
                related = session.run(RELATED, cve_id=key, timeout=8).data()
            except Exception:
                related = []
    except Exception as err:
        return {"found": False, "cve_id": key, "database": DATABASE, "error": str(err)}
    finally:
        if driver is not None:
            driver.close()

    products = [item for item in (row["products"] or []) if item and item.get("product")]
    return {
        "found": True,
        "cve_id": key,
        "database": DATABASE,
        "links": _clean_links(row["links"]),
        "products": products,
        "cwes": [str(item) for item in (row["cwes"] or []) if item],
        "same_product": int(counts["same_product"] or 0) if counts else 0,
        "same_vendor": int(counts["same_vendor"] or 0) if counts else 0,
        "same_cwe": int(counts["same_cwe"] or 0) if counts else 0,
        "related": [
            {
                "cve_id": item["cve_id"],
                "published": None if item["published"] is None else str(item["published"]),
                "product": item["product"],
            }
            for item in related
        ],
    }

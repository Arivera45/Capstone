"""Retrieve cited notes for a CVE explanation. The retriever does not score the CVE."""

from literature.retrieve import retrieve_for_cve

__all__ = ["retrieve_for_cve"]

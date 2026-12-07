"""Small client for the OSV API (https://google.github.io/osv.dev/api/).

Two steps, because querybatch only returns vulnerability ids:
  1. POST /v1/querybatch  -> which packages have which vuln ids
  2. GET  /v1/vulns/{id}  -> summary, severity, fixed versions for each id
"""

from __future__ import annotations

from dataclasses import dataclass, field

import requests

from .parsers import Package

API = "https://api.osv.dev/v1"
BATCH_LIMIT = 1000  # OSV accepts up to 1000 queries per batch call

SEVERITY_ORDER = ["UNKNOWN", "LOW", "MODERATE", "HIGH", "CRITICAL"]


@dataclass
class Vulnerability:
    id: str
    summary: str
    severity: str
    aliases: list[str] = field(default_factory=list)
    fixed_in: list[str] = field(default_factory=list)
    url: str = ""


@dataclass
class Finding:
    package: Package
    vulns: list[Vulnerability]

    @property
    def worst(self) -> str:
        return max((v.severity for v in self.vulns), key=SEVERITY_ORDER.index)


class OSVClient:
    def __init__(self, session: requests.Session | None = None, timeout: float = 30):
        self.session = session or requests.Session()
        self.timeout = timeout
        self._cache: dict[str, dict] = {}

    def scan(self, packages: list[Package]) -> list[Finding]:
        ids_per_package = self._query_batch(packages)
        findings = []
        for pkg, ids in ids_per_package.items():
            vulns = [self._to_vuln(self._get_vuln(vid), pkg) for vid in ids]
            findings.append(Finding(pkg, vulns))
        # worst first, and runtime packages before dev tooling: that's the fix order
        findings.sort(key=lambda f: (-SEVERITY_ORDER.index(f.worst), f.package.dev, f.package.name))
        return findings

    def _query_batch(self, packages: list[Package]) -> dict[Package, list[str]]:
        result: dict[Package, list[str]] = {}
        for start in range(0, len(packages), BATCH_LIMIT):
            chunk = packages[start : start + BATCH_LIMIT]
            body = {
                "queries": [
                    {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
                    for p in chunk
                ]
            }
            resp = self.session.post(f"{API}/querybatch", json=body, timeout=self.timeout)
            resp.raise_for_status()
            # results come back in the same order as the queries
            for pkg, res in zip(chunk, resp.json().get("results", [])):
                ids = [v["id"] for v in res.get("vulns", [])]
                if ids:
                    result[pkg] = ids
        return result

    def _get_vuln(self, vuln_id: str) -> dict:
        if vuln_id not in self._cache:
            resp = self.session.get(f"{API}/vulns/{vuln_id}", timeout=self.timeout)
            resp.raise_for_status()
            self._cache[vuln_id] = resp.json()
        return self._cache[vuln_id]

    @staticmethod
    def _to_vuln(data: dict, pkg: Package) -> Vulnerability:
        return Vulnerability(
            id=data["id"],
            summary=data.get("summary") or (data.get("details") or "").split("\n")[0][:200],
            severity=_severity(data),
            aliases=data.get("aliases", []),
            fixed_in=_fixed_versions(data, pkg),
            url=f"https://osv.dev/vulnerability/{data['id']}",
        )


def _severity(data: dict) -> str:
    # GitHub advisories put a plain label here. CVSS vectors alone would need a calculator.
    label = (data.get("database_specific") or {}).get("severity", "").upper()
    if label == "MEDIUM":
        label = "MODERATE"
    return label if label in SEVERITY_ORDER else "UNKNOWN"


def _fixed_versions(data: dict, pkg: Package) -> list[str]:
    fixed = []
    for affected in data.get("affected", []):
        p = affected.get("package", {})
        if p.get("name", "").lower() != pkg.name.lower():
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event and event["fixed"] not in fixed:
                    fixed.append(event["fixed"])
    return fixed

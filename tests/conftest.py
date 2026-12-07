import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"

# what the fake OSV knows about: (package, version) -> advisory ids
KNOWN = {
    ("lodash", "4.17.15"): ["GHSA-p6mc-m468-83gw", "GHSA-35jh-r3h4-6jhm"],
    ("minimist", "1.2.0"): ["GHSA-vh95-rmgr-6w4m"],  # a dev dependency in the fixture lock
}
ADVISORIES = {
    "GHSA-p6mc-m468-83gw": "osv_lodash_1.json",
    "GHSA-35jh-r3h4-6jhm": "osv_lodash_2.json",
    "GHSA-vh95-rmgr-6w4m": "osv_minimist.json",
}


class FakeResponse:
    def __init__(self, data, status=200):
        self._data = data
        self.status_code = status

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests

            raise requests.HTTPError(f"{self.status_code}")


class FakeSession:
    """Answers the way OSV does, from the saved advisories in fixtures/."""

    def __init__(self):
        self.calls = []
        self.severity_override = {}  # advisory id -> severity label, for ordering tests

    def post(self, url, json=None, timeout=None):
        self.calls.append(("POST", url))
        results = []
        for q in json["queries"]:
            ids = KNOWN.get((q["package"]["name"], q["version"]), [])
            results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
        return FakeResponse({"results": results})

    def get(self, url, timeout=None):
        self.calls.append(("GET", url))
        vuln_id = url.rsplit("/", 1)[-1]
        data = json.loads((FIXTURES / ADVISORIES[vuln_id]).read_text())
        if vuln_id in self.severity_override:
            data["database_specific"]["severity"] = self.severity_override[vuln_id]
        return FakeResponse(data)


@pytest.fixture
def fake_session():
    return FakeSession()


@pytest.fixture
def fixtures():
    return FIXTURES

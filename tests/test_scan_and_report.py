import json

from vulnreport.cli import main
from vulnreport.osv import OSVClient
from vulnreport.parsers import Package, parse_file
from vulnreport.report import build_context, render


def scan(fake_session, fixtures):
    pkgs = parse_file(fixtures / "package-lock.json")
    return pkgs, OSVClient(session=fake_session).scan(pkgs)


def test_scan_finds_lodash(fake_session, fixtures):
    _, findings = scan(fake_session, fixtures)
    assert [f.package.name for f in findings] == ["lodash", "minimist"]
    f = findings[0]
    assert f.package == Package("npm", "lodash", "4.17.15")
    assert f.worst == "HIGH"
    assert {v.id for v in f.vulns} == {"GHSA-p6mc-m468-83gw", "GHSA-35jh-r3h4-6jhm"}
    assert {tuple(v.fixed_in) for v in f.vulns} == {("4.17.19",), ("4.17.21",)}


def test_one_batch_call_and_cached_details(fake_session, fixtures):
    scan(fake_session, fixtures)
    posts = [c for c in fake_session.calls if c[0] == "POST"]
    gets = [c for c in fake_session.calls if c[0] == "GET"]
    assert len(posts) == 1
    assert len(gets) == 3


def test_markdown_report(fake_session, fixtures):
    pkgs, findings = scan(fake_session, fixtures)
    md = render("md", build_context("package-lock.json", len(pkgs), findings))
    assert "## lodash 4.17.15 (npm)" in md
    assert "| HIGH | 2 |" in md
    assert "## minimist 1.2.0 (npm, dev only)" in md
    assert "1 of the vulnerable packages are dev-only" in md
    assert "[GHSA-35jh-r3h4-6jhm](https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm)" in md


def test_html_escapes_advisory_text(fake_session, fixtures):
    pkgs, findings = scan(fake_session, fixtures)
    findings[0].vulns[0].summary = "<script>alert(1)</script>"
    html = render("html", build_context("package-lock.json", len(pkgs), findings))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_json_report(fake_session, fixtures):
    pkgs, findings = scan(fake_session, fixtures)
    data = json.loads(render("json", build_context("x", len(pkgs), findings)))
    assert data["vulnerable_packages"] == 2
    assert data["vulnerable_dev"] == 1
    assert data["findings"][0]["worst"] == "HIGH"
    assert data["findings"][1]["package"]["dev"] is True


def test_cli_exit_codes(monkeypatch, fake_session, fixtures, tmp_path):
    monkeypatch.setattr("vulnreport.osv.requests.Session", lambda: fake_session)
    lock = str(fixtures / "package-lock.json")
    out = tmp_path / "r.html"

    assert main([lock, "-f", "html", "-o", str(out)]) == 1  # HIGH found, default --fail-on high
    assert out.read_text().startswith("<!doctype html>")
    assert main([lock, "--fail-on", "critical", "-o", str(out)]) == 0
    assert main([lock, "--fail-on", "none", "-o", str(out)]) == 0
    assert main([str(tmp_path / "missing.json")]) == 2


def test_docx_via_pandoc(monkeypatch, fake_session, fixtures, tmp_path):
    import shutil

    import pytest

    if not shutil.which("pandoc"):
        pytest.skip("pandoc not installed")
    monkeypatch.setattr("vulnreport.osv.requests.Session", lambda: fake_session)
    out = tmp_path / "r.docx"
    assert main([str(fixtures / "package-lock.json"), "-f", "docx", "-o", str(out)]) == 1
    assert out.read_bytes()[:2] == b"PK"  # docx is a zip


def test_runtime_before_dev_at_same_severity(fake_session, fixtures):
    fake_session.severity_override = {"GHSA-vh95-rmgr-6w4m": "HIGH"}
    _, findings = scan(fake_session, fixtures)
    assert [f.worst for f in findings] == ["HIGH", "HIGH"]
    assert [f.package.name for f in findings] == ["lodash", "minimist"]


def test_skip_dev(monkeypatch, fake_session, fixtures, tmp_path):
    monkeypatch.setattr("vulnreport.osv.requests.Session", lambda: fake_session)
    out = tmp_path / "r.json"
    main([str(fixtures / "package-lock.json"), "--skip-dev", "-f", "json", "-o", str(out)])
    data = json.loads(out.read_text())
    assert [f["package"]["name"] for f in data["findings"]] == ["lodash"]
    assert data["skipped_dev"] == 2  # eslint and minimist; ms is also used at runtime

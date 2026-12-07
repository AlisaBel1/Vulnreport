# vulnreport

[![CI](https://github.com/AlisaBel1/vulnreport/actions/workflows/ci.yml/badge.svg)](https://github.com/AlisaBel1/vulnreport/actions/workflows/ci.yml)

A small CLI that checks a project's dependencies for known vulnerabilities and writes a report.
I wrote it to audit my own projects: it reads `package-lock.json` or `requirements.txt`, asks the
[OSV](https://osv.dev) database which versions are affected, and renders the result as HTML,
Markdown, JSON or a Word document.

```text
$ vulnreport package-lock.json --format html -o report.html
Checking 415 packages from package-lock.json ...
Report written to report.html
```

## Why

`npm audit` only covers npm and `pip-audit` only covers Python. I wanted one tool with the same
report for both, an exit code I can use in CI, and output I can hand to someone who doesn't read
terminal output.

## Install

```bash
pip install git+https://github.com/AlisaBel1/vulnreport
```

or with Docker:

```bash
docker build -t vulnreport .
docker run --rm -v "$PWD:/scan" vulnreport package-lock.json -f html -o report.html
```

## Usage

```bash
vulnreport package-lock.json                     # Markdown to stdout
vulnreport requirements.txt -f html -o r.html    # HTML report
vulnreport package-lock.json -f json -o r.json   # for other tools
vulnreport package-lock.json -f docx -o r.docx   # Word, needs pandoc
vulnreport package-lock.json --fail-on critical  # only fail the build on CRITICAL
vulnreport package-lock.json --skip-dev          # only what ships to users
```

### Dev vs runtime

Most of a typical `node_modules` never reaches users: bundlers, linters, test runners.
`package-lock.json` marks those with `"dev": true`, and vulnreport keeps that flag.
Dev-only packages are labelled in every report and listed after runtime ones of the same
severity, so the things that actually ship get fixed first. `--skip-dev` leaves them out.

On my React + Firebase app that's 243 of 415 packages. One of the four CRITICAL findings
(`cross-spawn`, Windows-only command injection) turned out to be a dev dependency.

| Exit code | Meaning |
|---|---|
| 0 | nothing at or above `--fail-on` (default `high`) |
| 1 | found something at or above `--fail-on` |
| 2 | unreadable file or OSV not reachable |

### In GitHub Actions

```yaml
- run: pip install git+https://github.com/AlisaBel1/vulnreport
- run: vulnreport package-lock.json -f md -o vulns.md
- if: always()
  run: cat vulns.md >> "$GITHUB_STEP_SUMMARY"
```

### As a Claude Code skill

`.claude/skills/vuln-report/SKILL.md` teaches Claude Code to run the scan, read the JSON and
explain which upgrades fix what. Copy the folder into a project's `.claude/skills/` and ask
"check our dependencies for vulnerabilities".

## How it works

1. **Parse.** `parsers.py` turns the lock file into `(ecosystem, name, version, dev)` entries.
   Lockfile v1, v2 and v3 are supported. If the same version is installed both under a dev
   tool and under a runtime package, it counts as runtime. For Python, only exact pins (`==`) are checked,
   because anything else would need a resolver.
2. **Query.** `osv.py` sends all packages in one `POST /v1/querybatch` call (1000 per batch),
   which returns only vulnerability ids. Then it fetches `GET /v1/vulns/{id}` for each id,
   with a cache so an advisory shared by several packages is fetched once.
3. **Report.** `report.py` builds one context dict and renders it with Jinja templates
   from `templates/`. HTML output is auto-escaped, since advisory text is external input.
   Word output is the Markdown template converted by pandoc.

Severity comes from the GitHub advisory label (`database_specific.severity`). Advisories
that only carry a CVSS vector show as `UNKNOWN`.

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
ruff check .
```

Tests don't touch the network: a fake session answers like OSV does, using saved advisories
in `tests/fixtures/`.

## Ideas for later

- CycloneDX / SPDX SBOM as input
- CVSS score from the vector when there's no label
- `yarn.lock` and `poetry.lock`

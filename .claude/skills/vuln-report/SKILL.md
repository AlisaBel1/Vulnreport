---
name: vuln-report
description: Check a project's dependencies for known vulnerabilities with vulnreport and explain what to upgrade. Use when asked to audit dependencies, check a package-lock.json or requirements.txt for CVEs, or before a release.
---

# Dependency vulnerability report

1. Find the dependency file in the project: `package-lock.json` for Node,
   `requirements*.txt` (pinned with `==`) for Python. If there is only a
   `package.json`, run `npm install --package-lock-only` first.
2. Run the scan and keep the JSON so you can read it:
   ```bash
   vulnreport <file> -f json -o reports/vulns.json --fail-on none
   ```
   Not installed? `pip install git+https://github.com/AlisaBel1/vulnreport`
   or use Docker: `docker run --rm -v "$PWD:/scan" vulnreport <file> -f json --fail-on none`.
3. Read `reports/vulns.json` and answer with:
   - how many packages were checked and how many are vulnerable
   - the CRITICAL and HIGH ones first: package, version, advisory id, one line on the risk
   - runtime packages (`"dev": false`) before dev-only ones: a dev-only package runs on the
     developer's machine or in CI, so say that, and lower its priority unless CI is exposed
   - the smallest upgrade that fixes each (`fixed_in`), and whether it is a major version bump
   - packages with "no fix yet" separately, with a note on whether the vulnerable code path is likely used
4. Don't upgrade anything yourself unless asked. If asked, upgrade one package
   at a time and run the project's tests after each.
5. If the user wants a document, also run `-f html -o reports/vulns.html`
   (or `-f docx` for Word).

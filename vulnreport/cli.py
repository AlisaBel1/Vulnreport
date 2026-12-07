"""vulnreport: check a project's dependencies against OSV and write a report.

Exit codes (handy in CI):
  0  nothing at or above --fail-on
  1  found something at or above --fail-on
  2  bad input or the API couldn't be reached
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import requests

from .osv import SEVERITY_ORDER, OSVClient
from .parsers import parse_file
from .report import build_context, render


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vulnreport",
        description="Check dependencies for known vulnerabilities (OSV) and write a report.",
    )
    parser.add_argument("file", type=Path, help="package-lock.json or requirements.txt")
    parser.add_argument("-f", "--format", choices=["html", "md", "json", "docx"], default="md")
    parser.add_argument("-o", "--output", type=Path, help="write here instead of stdout")
    parser.add_argument(
        "--skip-dev",
        action="store_true",
        help="ignore dev-only npm packages (build tools, linters, test runners)",
    )
    parser.add_argument(
        "--fail-on",
        choices=[s.lower() for s in SEVERITY_ORDER[1:]] + ["none"],
        default="high",
        help="exit with 1 if anything this severe or worse is found (default: high)",
    )
    args = parser.parse_args(argv)

    try:
        packages = parse_file(args.file)
    except (OSError, ValueError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    skipped_dev = 0
    if args.skip_dev:
        runtime = [p for p in packages if not p.dev]
        skipped_dev = len(packages) - len(runtime)
        packages = runtime

    print(f"Checking {len(packages)} packages from {args.file} ...", file=sys.stderr)
    try:
        findings = OSVClient().scan(packages)
    except requests.RequestException as err:
        print(f"error: OSV request failed: {err}", file=sys.stderr)
        return 2

    context = build_context(str(args.file), len(packages), findings, skipped_dev)

    if args.format == "docx":
        if not args.output:
            print("error: --format docx needs -o report.docx", file=sys.stderr)
            return 2
        try:
            to_docx(render("md", context), args.output)
        except (OSError, subprocess.CalledProcessError) as err:
            print(f"error: pandoc failed: {err}", file=sys.stderr)
            return 2
        print(f"Report written to {args.output}", file=sys.stderr)
        return exit_code(findings, args.fail_on)

    output = render(args.format, context)
    if args.output:
        args.output.write_text(output, encoding="utf-8")
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(output)

    return exit_code(findings, args.fail_on)


def exit_code(findings, fail_on: str) -> int:
    if fail_on == "none" or not findings:
        return 0
    threshold = SEVERITY_ORDER.index(fail_on.upper())
    worst = max(SEVERITY_ORDER.index(f.worst) for f in findings)
    return 1 if worst >= threshold else 0


def to_docx(markdown: str, output: Path) -> None:
    """Word report: the Markdown template goes through pandoc."""
    if not shutil.which("pandoc"):
        raise OSError("pandoc is not installed (it is in the Docker image)")
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as tmp:
        tmp.write(markdown)
    subprocess.run(["pandoc", tmp.name, "-o", str(output)], check=True)
    Path(tmp.name).unlink()


if __name__ == "__main__":
    sys.exit(main())

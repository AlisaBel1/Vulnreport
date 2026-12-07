"""Render scan results with Jinja templates (HTML, Markdown) or as plain JSON."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone

from jinja2 import Environment, PackageLoader, select_autoescape

from .osv import SEVERITY_ORDER, Finding

env = Environment(
    loader=PackageLoader("vulnreport", "templates"),
    # advisory text comes from outside, so HTML must be escaped.
    # select_autoescape matches the file ending, and ours end in .html.j2, not .html
    autoescape=select_autoescape(["html.j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def build_context(
    source: str, total_packages: int, findings: list[Finding], skipped_dev: int = 0
) -> dict:
    counts = Counter(v.severity for f in findings for v in f.vulns)
    return {
        "source": source,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "total_packages": total_packages,
        "skipped_dev": skipped_dev,
        "vulnerable_packages": len(findings),
        "vulnerable_dev": sum(f.package.dev for f in findings),
        "total_vulns": sum(counts.values()),
        # highest first, only the ones that actually occur
        "counts": [(s, counts[s]) for s in reversed(SEVERITY_ORDER) if counts[s]],
        "findings": findings,
    }


def render(fmt: str, context: dict) -> str:
    if fmt == "json":
        data = dict(context)
        data["findings"] = [asdict(f) | {"worst": f.worst} for f in context["findings"]]
        return json.dumps(data, indent=2)
    template = env.get_template(f"report.{fmt}.j2")
    return template.render(**context)

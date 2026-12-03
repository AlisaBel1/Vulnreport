"""Turn dependency files into a flat list of (ecosystem, name, version)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Package:
    ecosystem: str  # the names OSV uses: "npm", "PyPI"
    name: str
    version: str


def parse_file(path: Path) -> list[Package]:
    name = path.name
    if name == "package-lock.json":
        return parse_package_lock(path.read_text(encoding="utf-8"))
    if name.startswith("requirements") and name.endswith(".txt"):
        return parse_requirements(path.read_text(encoding="utf-8"))
    raise ValueError(
        f"Don't know how to read {name}. Supported: package-lock.json, requirements*.txt"
    )


def parse_package_lock(text: str) -> list[Package]:
    data = json.loads(text)
    found: set[Package] = set()

    # lockfile v2/v3: everything is under "packages", keyed by its node_modules path
    for key, info in data.get("packages", {}).items():
        if not key or "version" not in info:
            continue  # "" is the project itself
        if info.get("link"):
            continue  # workspace symlink, not a real install
        name = info.get("name") or key.split("node_modules/")[-1]
        found.add(Package("npm", name, info["version"]))

    # lockfile v1 only has the nested "dependencies" tree
    if not data.get("packages"):
        _walk_v1(data.get("dependencies", {}), found)

    return sorted(found, key=lambda p: (p.name, p.version))


def _walk_v1(deps: dict, found: set[Package]) -> None:
    for name, info in deps.items():
        if "version" in info and not info["version"].startswith(("file:", "git")):
            found.add(Package("npm", name, info["version"]))
        _walk_v1(info.get("dependencies", {}), found)


# only exact pins can be checked: "requests==2.31.0"
_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)")


def parse_requirements(text: str) -> list[Package]:
    found = []
    for line in text.splitlines():
        match = _PIN.match(line)
        if match:
            found.append(Package("PyPI", match.group(1).lower(), match.group(2)))
    return found

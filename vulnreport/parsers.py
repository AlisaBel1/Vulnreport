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
    dev: bool = False  # only needed for development, never shipped to users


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
    # (name, version) -> dev. The same version can be installed in several places;
    # if any copy is a runtime dependency, the package counts as runtime.
    found: dict[tuple[str, str], bool] = {}

    # lockfile v2/v3: everything is under "packages", keyed by its node_modules path
    for key, info in data.get("packages", {}).items():
        if not key or "version" not in info:
            continue  # "" is the project itself
        if info.get("link"):
            continue  # workspace symlink, not a real install
        name = info.get("name") or key.split("node_modules/")[-1]
        _add(found, name, info["version"], info.get("dev", False))

    # lockfile v1 only has the nested "dependencies" tree
    if not data.get("packages"):
        _walk_v1(data.get("dependencies", {}), found)

    return sorted(
        (Package("npm", name, version, dev) for (name, version), dev in found.items()),
        key=lambda p: (p.name, p.version),
    )


def _add(found: dict, name: str, version: str, dev: bool) -> None:
    # "devOptional" is not dev-only (a runtime package may need it), so only "dev" counts
    key = (name, version)
    found[key] = found.get(key, True) and bool(dev)


def _walk_v1(deps: dict, found: dict) -> None:
    for name, info in deps.items():
        if "version" in info and not info["version"].startswith(("file:", "git")):
            _add(found, name, info["version"], info.get("dev", False))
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

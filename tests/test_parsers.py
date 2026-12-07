import json

import pytest

from vulnreport.parsers import Package, parse_file, parse_package_lock, parse_requirements


def test_package_lock_v3(fixtures):
    pkgs = parse_file(fixtures / "package-lock.json")
    assert Package("npm", "lodash", "4.17.15") in pkgs
    assert Package("npm", "@scope/thing", "2.0.0") in pkgs
    # nested install keeps its own name, not the full path
    assert Package("npm", "loose-envify", "1.4.0") in pkgs
    # the root project and workspace links are skipped
    assert all(p.name not in ("demo", "packages/local-lib") for p in pkgs)


def test_dev_flag(fixtures):
    pkgs = {p.name: p for p in parse_file(fixtures / "package-lock.json")}
    assert pkgs["eslint"].dev is True
    assert pkgs["minimist"].dev is True
    assert pkgs["lodash"].dev is False
    # installed under eslint (dev) AND at the top level (runtime): runtime wins
    assert pkgs["ms"].dev is False


def test_package_lock_v1():
    lock = {
        "lockfileVersion": 1,
        "dependencies": {
            "express": {"version": "4.17.1", "dependencies": {"qs": {"version": "6.7.0"}}},
            "jest": {"version": "29.0.0", "dev": True},
            "my-fork": {"version": "git+https://github.com/me/fork.git"},
        },
    }
    pkgs = parse_package_lock(json.dumps(lock))
    assert pkgs == [
        Package("npm", "express", "4.17.1"),
        Package("npm", "jest", "29.0.0", dev=True),
        Package("npm", "qs", "6.7.0"),
    ]


def test_requirements_only_pins(fixtures):
    pkgs = parse_requirements((fixtures / "requirements.txt").read_text())
    assert pkgs == [
        Package("PyPI", "requests", "2.19.0"),
        Package("PyPI", "jinja2", "3.1.2"),
        Package("PyPI", "uvicorn", "0.30.0"),
    ]


def test_unknown_file(tmp_path):
    f = tmp_path / "Gemfile.lock"
    f.write_text("")
    with pytest.raises(ValueError, match="Supported"):
        parse_file(f)

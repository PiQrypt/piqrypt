# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PiQrypt Inc.
"""
Every install command and every import shown to users must exist.

Run it from the repository root with the interpreter of a clean environment
where the built wheel is installed:

    python -I scripts/check_docs.py

Exit code 0 means no broken reference.
"""

import ast
import contextlib
import html
import importlib
import io
import os
import re
import subprocess
import sys
import tempfile
from importlib.metadata import metadata
from pathlib import Path

PACKAGES = ("piqrypt", "aiss-standard")
SKIPPED = ("CHANGELOG.md", "tests/", "build/")  # the changelog is history
INSTALL = re.compile(r"pip3? install([^\n`#<>|&;]*)")
FROM = re.compile(
    r"\bfrom\s+((?:piqrypt|aiss|bridges|vigil|trustgate|cli)(?:_\w+)?(?:\.\w+)*)[ \t]+import[ \t]+"
    r"(?:\(([^)]*)\)|([A-Za-z_]\w*(?:[ \t]+as[ \t]+\w+)?"
    r"(?:[ \t]*,[ \t]*[A-Za-z_]\w*(?:[ \t]+as[ \t]+\w+)?)*))"
)


def tracked_files():
    listed = subprocess.run(
        ["git", "ls-files", "-z"], capture_output=True, encoding="utf-8", check=True
    ).stdout.split("\0")
    for name in listed:
        base = name.rsplit("/", 1)[-1]
        if (
            not name
            or name.startswith(SKIPPED)
            or base.startswith("test_")
            or base == "conftest.py"
        ):
            continue
        if name.endswith((".md", ".html")):
            yield name, False
        elif name.endswith(".py") and name.startswith(("bridges/", "cli/")):
            yield name, True


def bridge_names(module):
    """Names a bridge module defines, read without importing its framework."""
    parts = module.split(".")
    parts = parts[parts.index("bridges") :]
    if parts == ["bridges"]:
        return {p.name for p in Path("bridges").iterdir() if (p / "__init__.py").is_file()}
    source = Path(*parts)
    source = source / "__init__.py" if source.is_dir() else source.with_suffix(".py")
    if not source.is_file():
        return None
    found = set()

    def visit(nodes):
        for node in nodes:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                found.add(node.name)
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                found.update((a.asname or a.name.split(".")[0]) for a in node.names)
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                found.update(t.id for t in targets if isinstance(t, ast.Name))
            for field in ("body", "orelse", "finalbody", "handlers"):
                visit(getattr(node, field, []))

    visit(ast.parse(source.read_text(encoding="utf-8-sig")).body)
    return found


def missing(module, names):
    if module.startswith(("bridges", "piqrypt.bridges")):
        known = bridge_names(module)
        if known is None:
            return [f"module {module} does not exist"]
        return [f"{module} has no {n}" for n in names if n not in known]
    try:
        loaded = importlib.import_module(module)
    except Exception as exc:
        return [f"module {module} does not import ({type(exc).__name__})"]
    problems = []
    for name in names:
        if not hasattr(loaded, name):
            try:
                importlib.import_module(f"{module}.{name}")
            except Exception:
                problems.append(f"{module} has no {name}")
    return problems


def check_file(name, is_source, extras):
    text = Path(name).read_text(encoding="utf-8-sig", errors="replace")
    if name.endswith(".html"):
        text = html.unescape(re.sub(r"<[^<>\n]*>", "", text))
    problems = []

    def report(position, message):
        problems.append(f"{name}:{text.count(chr(10), 0, position) + 1}: {message}")

    for found in INSTALL.finditer(text):
        for token in found.group(1).split():
            token = token.strip("\"'()*,.:")
            if not token.startswith(("piqrypt", "aiss")) or token.endswith(".whl"):
                continue
            package = re.match(r"[\w.-]+", token).group(0).rstrip(".")
            if package not in PACKAGES:
                report(found.start(), f"unknown package {package}")
                continue
            asked = re.match(r"[\w.-]+\[([\w ,-]+)\]", token)
            for extra in asked.group(1).split(",") if asked else []:
                if package == "piqrypt" and extra.strip() not in extras:
                    report(found.start(), f"unknown extra {extra.strip()}")
    for found in FROM.finditer(text):
        module = found.group(1)
        if is_source and not module.startswith(("piqrypt_", "piqrypt.bridges")):
            continue
        listed = re.sub(r"#[^\n]*", "", found.group(2) or found.group(3))
        names = [part.split()[0] for part in listed.split(",") if part.split()]
        names = [n for n in names if n.isidentifier()]
        for problem in missing(module, names):
            report(found.start(), problem)
    return problems


def main():
    extras = set(metadata("piqrypt").get_all("Provides-Extra") or [])
    with tempfile.TemporaryDirectory() as home:
        # Importing the package must never touch the real home directory.
        os.environ["HOME"] = os.environ["USERPROFILE"] = home
        os.environ["PIQRYPT_TELEMETRY_ENDPOINT"] = "pytest-no-network://telemetry"
        with contextlib.redirect_stdout(io.StringIO()):  # imports may print warnings
            problems = [
                p for name, source in tracked_files() for p in check_file(name, source, extras)
            ]
    print("\n".join(problems))
    print(f"{len(problems)} broken reference(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

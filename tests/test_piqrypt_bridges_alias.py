# SPDX-License-Identifier: Apache-2.0
"""piqrypt.bridges.<name> and bridges.<name> are the same module (or both fail to import).

Run in a child process: under pytest the repository root has an __init__.py, which makes the
name "piqrypt" resolve to the repository root instead of the package.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
NAMES = "autogen crewai hermes langchain mcp ollama openclaw ros rpi session".split()

CHILD = """
import importlib, sys
name = sys.argv[1]
results = []
for path in ("bridges." + name, "piqrypt.bridges." + name):
    try:
        results.append(importlib.import_module(path))
    except ImportError:
        results.append(None)
if results[0] is None or results[1] is None:
    assert results[0] is None and results[1] is None, "only one path imports"
    print("both-fail")
else:
    assert results[0] is results[1], "two different modules"
    print("same")
"""


@pytest.mark.parametrize("name", NAMES)
def test_both_paths_agree(name, tmp_path):
    env = dict(os.environ, HOME=str(tmp_path), USERPROFILE=str(tmp_path),
               PYTHONPATH=str(REPO_ROOT), PYTHONUTF8="1")
    done = subprocess.run([sys.executable, "-c", CHILD, name], env=env, cwd=str(tmp_path),
                          capture_output=True, encoding="utf-8", errors="replace", timeout=180)
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip().splitlines()[-1] in ("same", "both-fail")

import sys
import tempfile
import atexit
import shutil
from pathlib import Path

import os
import pytest

# ── PIQRYPT_HOME isolation — must be set before any aiss import ────────────────
# conftest.py is loaded BEFORE test collection, so mutations here ensure that
# ALL aiss modules (license, telemetry, registry, memory, …) are initialised
# with an empty per-session directory, never with the developer's real
# ~/.piqrypt state.
#
# aiss.telemetry reads HOME / USERPROFILE (not PIQRYPT_HOME) to build its
# config_file path.  We override all three so that every aiss module ends up
# in the same isolated tree regardless of which env-var it prefers.
_SESSION_PIQRYPT_HOME = Path(tempfile.mkdtemp(prefix="piqrypt_pytest_"))
_SESSION_FAKE_HOME = _SESSION_PIQRYPT_HOME  # aiss.telemetry: HOME / ".piqrypt"
os.environ["PIQRYPT_HOME"] = str(_SESSION_PIQRYPT_HOME)
os.environ["HOME"] = str(_SESSION_FAKE_HOME)
os.environ["USERPROFILE"] = str(_SESSION_FAKE_HOME)
atexit.register(shutil.rmtree, str(_SESSION_PIQRYPT_HOME), True)

# Test runs must never reach the production Trust Server. An invalid URL
# scheme fails instantly (no DNS lookup, no connection attempt) and the
# telemetry client swallows the error. setdefault keeps an explicit
# override possible for anyone who wants to point tests at a local
# listener.
os.environ.setdefault("PIQRYPT_TELEMETRY_ENDPOINT", "pytest-no-network://telemetry")
os.environ.setdefault("PIQRYPT_TRIAL_ENDPOINT", "pytest-no-network://trial")

_REPO_ROOT = Path(__file__).resolve().parent


def pytest_configure(config):
    """Insert repo root at head of sys.path before any test collection."""
    if str(_REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(_REPO_ROOT))
    # Force reload de aiss depuis le repo local si deja charge
    for mod_name in list(sys.modules.keys()):
        if mod_name == "aiss" or mod_name.startswith("aiss."):
            del sys.modules[mod_name]


# SPDX-License-Identifier: MIT
"""
Configuration pytest — PiQrypt v1.7.1

Les bridges nécessitent des packages optionnels (crewai, langchain, etc.) non
disponibles dans tous les environnements CI. Ce conftest.py gère le skip
conditionnel pour éviter les erreurs de collection.
"""

import sys
from pathlib import Path

# Ajouter les répertoires bridges au sys.path pour les modules locaux
_BRIDGES_DIR = Path(__file__).parent / "bridges"
for _bridge_dir in _BRIDGES_DIR.iterdir():
    if _bridge_dir.is_dir() and str(_bridge_dir) not in sys.path:
        sys.path.insert(0, str(_bridge_dir))

collect_ignore_glob = []

# autogen : lève ImportError au niveau package — ignorer inconditionnellement
collect_ignore_glob.append("bridges/autogen/*")

# Bridges avec dépendances optionnelles — skippés si la dépendance est absente
_BRIDGE_DEPS = {
    "bridges/crewai": "crewai",
    "bridges/langchain": "langchain",
    "bridges/mcp": "mcp",
    "bridges/ollama": "ollama",
    "bridges/openclaw": None,  # module local — path ajouté via sys.path ci-dessus
    "bridges/ros": "rclpy",
    "bridges/rpi": "RPi",
    "bridges/session": None,  # module local — path ajouté via sys.path ci-dessus
}


def _dep_available(pkg):
    if pkg is None:
        return True
    try:
        __import__(pkg)
        return True
    except ImportError:
        return False


for bridge_path, dep in _BRIDGE_DEPS.items():
    if not _dep_available(dep):
        collect_ignore_glob.append(f"{bridge_path}/*")


def pytest_collection_modifyitems(session, config, items):
    """Force test_bridge_protocol.py to be collected last to avoid
    sys.modules contamination of aiss mocks affecting other test files."""
    bridge_items = [i for i in items if "test_bridge_protocol" in str(i.fspath)]
    other_items = [i for i in items if "test_bridge_protocol" not in str(i.fspath)]
    items[:] = other_items + bridge_items


@pytest.fixture(scope="session", autouse=True)
def _isolated_piqrypt_home():
    """Expose the per-session isolated PIQRYPT_HOME to tests that need the path.

    PIQRYPT_HOME is set at conftest.py module-level (before any aiss import)
    so that ALL aiss modules see the isolated directory from the start.
    This fixture simply yields that path and is a no-op for cleanup (the
    atexit handler registered at module level removes the directory on exit).
    """
    yield _SESSION_PIQRYPT_HOME

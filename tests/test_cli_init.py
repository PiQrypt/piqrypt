# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
"""
`piqrypt init`: the identity it creates must be protected as announced,
loadable by the bridges, and readable afterwards.

Every command runs in a child process with its own empty home directory.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PASSPHRASE = "correct-horse-battery"

INIT = r"""
import getpass, sys, types
import cli.cmd_onboarding as o
getpass.getpass = lambda *a, **k: sys.argv[2]
class _Proc:
    def terminate(self): pass
o._start_vigil_bg = lambda: _Proc()
o._wait_vigil = lambda timeout=12: False
o._copy_to_clipboard = lambda text: False
sys.exit(o.cmd_init(types.SimpleNamespace(name=sys.argv[1], bridge="langchain", no_browser=True)))
"""

STAMP_AND_VERIFY = r"""
import json, sys
import aiss
from bridges._runtime import get_chain, resolve_identity
priv, pub, agent_id, store = resolve_identity(identity_file=sys.argv[1])
get_chain(agent_id, store, priv, pub).stamp({"event_type": "test_action"})
events = aiss.load_events(agent_name=store)
aiss.verify_chain(events, aiss.export_identity(agent_id, pub))
print("RESULT " + json.dumps({"store": store, "agent_id": agent_id, "events": len(events)}))
"""


def _run(home: Path, args, passphrase=""):
    env = {
        **os.environ,
        "HOME": str(home),
        "USERPROFILE": str(home),
        "PIQRYPT_HOME": str(home / ".piqrypt"),
        "PYTHONPATH": str(ROOT),
        "PYTHONIOENCODING": "utf-8",
        "PIQRYPT_TELEMETRY_ENDPOINT": "pytest-no-network://telemetry",
    }
    env.pop("PIQRYPT_PASSPHRASE", None)
    if passphrase:
        env["PIQRYPT_PASSPHRASE"] = passphrase
    return subprocess.run(
        [sys.executable, *args], cwd=str(ROOT), env=env, capture_output=True,
        text=True, encoding="utf-8", errors="replace", timeout=120,
    )


def _result(proc):
    assert proc.returncode == 0, proc.stdout + proc.stderr
    line = [x for x in proc.stdout.splitlines() if x.startswith("RESULT ")][-1]
    return json.loads(line[len("RESULT "):])


@pytest.mark.parametrize("passphrase", ["", PASSPHRASE], ids=["plain", "passphrase"])
def test_init_identity_loads_and_chain_verifies(tmp_path, passphrase):
    init = _run(tmp_path, ["-c", INIT, "demo", passphrase])
    assert init.returncode == 0, init.stdout + init.stderr
    assert "not yet visible" not in init.stdout

    store = tmp_path / ".piqrypt"
    descriptor = json.loads((store / "demo.json").read_text(encoding="utf-8"))
    assert "private_key" not in descriptor
    assert descriptor["encrypted"] is bool(passphrase)

    agent = store / "agents" / "demo"
    assert (agent / "private.key.enc").exists() is bool(passphrase)
    assert (agent / "private.key.json").exists() is not bool(passphrase)
    if passphrase:
        for path in store.rglob("*"):
            if path.is_file():
                assert b'"private_key"' not in path.read_bytes(), path

    by_name = _result(_run(tmp_path, ["-c", STAMP_AND_VERIFY, "demo"], passphrase))
    assert by_name == {"store": "demo", "agent_id": descriptor["agent_id"], "events": 2}

    # a second process, using the path form shown in the bridge examples
    by_path = _result(
        _run(tmp_path, ["-c", STAMP_AND_VERIFY, "~/.piqrypt/demo.json"], passphrase)
    )
    assert by_path["events"] == 3


def test_init_never_overwrites_an_existing_file(tmp_path):
    store = tmp_path / ".piqrypt"
    store.mkdir()
    original = '{"private_key": "keep-me"}'
    (store / "demo.json").write_text(original, encoding="utf-8")

    init = _run(tmp_path, ["-c", INIT, "demo", ""])

    assert init.returncode == 1, init.stdout + init.stderr
    assert (store / "demo.json").read_text(encoding="utf-8") == original
    assert not (store / "agents" / "demo").exists()


@pytest.mark.parametrize("passphrase", ["", PASSPHRASE], ids=["plain", "passphrase"])
def test_stamp_command_accepts_the_init_file(tmp_path, passphrase):
    assert _run(tmp_path, ["-c", INIT, "demo", passphrase]).returncode == 0
    out = tmp_path / "event.json"

    stamp = _run(
        tmp_path,
        ["-m", "cli.main", "stamp", str(tmp_path / ".piqrypt" / "demo.json"),
         "--payload", '{"a": 1}', "--output", str(out), "--non-interactive"],
        passphrase,
    )

    assert stamp.returncode == 0, stamp.stdout + stamp.stderr
    assert out.exists()


@pytest.mark.parametrize("bridge", ["langchain", "mcp"])
def test_init_snippets_use_the_created_identity(bridge):
    from cli.cmd_onboarding import SNIPPETS

    assert 'identity_file="{name}"' in SNIPPETS[bridge]
    assert "agent_name=" not in SNIPPETS[bridge]

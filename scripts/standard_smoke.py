# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PiQrypt Inc.
"""
Gate before anything is pushed to the standard repository.

Run it with the interpreter of a clean environment where the freshly synced
standard package is installed. It works in a temporary home directory.

    python -I scripts/standard_smoke.py
"""

import os
import subprocess
import sys
import tempfile

CHILD = """
from pathlib import Path
import aiss
from aiss.agent_registry import list_agents
from aiss.identity import create_agent_identity
from aiss.memory import load_events, store_event

assert "site-packages" in Path(aiss.__file__).resolve().parts, aiss.__file__
info = create_agent_identity("smoke")
key = Path(info["key_path"])
before = key.read_bytes()
try:
    create_agent_identity("smoke")
except FileExistsError:
    pass
else:
    raise AssertionError("an existing identity was overwritten")
assert key.read_bytes() == before, "the key changed"
assert list_agents(), "the agent is not registered"

private, public = aiss.generate_keypair()
agent_id = aiss.derive_agent_id(public)
first = aiss.stamp_genesis_event(private, public, agent_id, {"n": 1})
store_event(first, agent_name="smoke")
second = aiss.stamp_event(private, agent_id, {"n": 2}, previous_hash=aiss.compute_event_hash(first))
store_event(second, agent_name="smoke")
events = load_events(agent_name="smoke", agent_id=agent_id)
assert len(events) == 2, len(events)
assert aiss.verify_chain(events, aiss.export_identity(agent_id, public))
print("ok  standard package: identity, registry, history, chain")
"""


def main():
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, HOME=home, USERPROFILE=home)
        command = [sys.executable, "-I", "-X", "utf8", "-c", CHILD]
        return subprocess.run(command, env=env, cwd=home, timeout=120).returncode


if __name__ == "__main__":
    sys.exit(main())

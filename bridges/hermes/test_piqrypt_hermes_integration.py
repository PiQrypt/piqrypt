# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 PiQrypt Inc.
"""
Integration tests — bridges/hermes against the REAL PiQrypt engine (no mocks).

The unit tests (test_piqrypt_hermes.py) mock the engine; these make sure the
bridge only uses functions that actually exist, stores real events and keeps a
verifiable hash chain across processes.

Each phase runs in a subprocess with an isolated HOME, so nothing is written to
the developer's real ~/.piqrypt.

Run: pytest test_piqrypt_hermes_integration.py -v
Skipped automatically when the engine (pip install piqrypt) is not installed.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
_ENGINE = importlib.util.find_spec("aiss") is not None

# Executed in a child process. argv: <bridge __init__.py> <phase>
_PROBE = r'''
import importlib.util, json, os, sys

spec = importlib.util.spec_from_file_location("piqrypt_hermes_under_test", sys.argv[1])
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)          # the bridge imports the engine first
import aiss

name = "hermes-it"
if sys.argv[2] == "first":
    aiss.create_agent_identity(name)
os.environ["PIQRYPT_AGENT_NAME"] = name


class Ctx:
    def __init__(self):
        self.hooks = {}

    def register_hook(self, hook, callback):
        self.hooks[hook] = callback


ctx = Ctx()
bridge.register(ctx)
h = ctx.hooks
h["on_session_start"](session_id="s1", model="m", platform="cli")
h["pre_llm_call"](session_id="s1", task_id="t", turn_id="u", user_message="hi",
                  conversation_history=[], is_first_turn=True, model="m", platform="cli")
for i, (tool, args) in enumerate([("terminal", {"command": "ls -la"}),
                                  ("web_search", {"query": "piqrypt"})]):
    kw = dict(tool_name=tool, args=args, task_id="t", session_id="s1",
              tool_call_id="c%d" % i, turn_id="u", api_request_id="r", middleware_trace=[])
    assert h["pre_tool_call"](**kw) is None
    h["post_tool_call"](result="output of " + tool, duration_ms=1, status="ok",
                        error_type=None, error_message=None, **kw)
h["on_session_end"](session_id="s1", completed=True)

events = aiss.load_events(agent_name=name)
ident = aiss.load_agent_identity(name)
print("RESULT " + json.dumps({
    "count":   len(events),
    "types":   [e["payload"]["event_type"] for e in events],
    "verify":  bool(aiss.verify_chain(events, ident)),
    "raw_args_leaked": "ls -la" in json.dumps(events),
    "agent_ids": sorted({e["agent_id"] for e in events}),
}))
'''


@unittest.skipUnless(_ENGINE, "real PiQrypt engine not installed (pip install piqrypt)")
class TestHermesBridgeRealEngine(unittest.TestCase):

    def _run(self, home, phase):
        env = dict(os.environ)
        env.update(HOME=home, USERPROFILE=home)          # Path.home() on POSIX / Windows
        for var in ("PIQRYPT_AGENT_NAME", "PIQRYPT_PASSPHRASE", "PIQRYPT_LOG_LEVEL"):
            env.pop(var, None)
        proc = subprocess.run(
            [sys.executable, "-c", _PROBE, str(HERE / "__init__.py"), phase],
            env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        lines = proc.stdout.splitlines()
        result = next(ln for ln in lines if ln.startswith("RESULT "))
        noise = [ln for ln in lines if "Event stored" in ln]
        return json.loads(result[len("RESULT "):]), noise

    def test_events_are_stored_signed_chained_and_survive_restart(self):
        with tempfile.TemporaryDirectory() as home:
            first, noise = self._run(home, "first")
            self.assertEqual(first["types"], [
                "agent_initialized", "session_start",
                "tool_intent", "tool_result", "tool_intent", "tool_result",
                "session_end",
            ])
            self.assertTrue(first["verify"], "engine rejected the hash chain")
            self.assertFalse(first["raw_args_leaked"])
            self.assertEqual(len(first["agent_ids"]), 1)
            self.assertEqual(noise, [], "engine INFO lines leaked to the Hermes terminal")

            # second Hermes process, same persistent identity: the chain must continue
            second, _ = self._run(home, "second")
            self.assertEqual(second["count"], 2 * first["count"])
            self.assertTrue(second["verify"], "chain broken across restart")
            self.assertEqual(second["agent_ids"], first["agent_ids"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 PiQrypt Inc.
"""
Tests — bridges/hermes/__init__.py
Plugin PiQrypt pour Hermes Agent

Run: pytest test_piqrypt_hermes.py -v

Unit tests run against a mocked engine. The mock mirrors the REAL `aiss` API
(stamp_event / store_event / compute_event_hash / load_events / IdentitySession)
and the REAL event shape (payload nested under "payload", "previous_hash" link),
and hooks are invoked the way Hermes invokes them (keyword arguments).
The real engine is exercised in test_piqrypt_hermes_integration.py.
"""
import hashlib
import inspect
import json
import os
import pathlib
import sys
import threading
import time
import types
import unittest
import uuid

# ── Mock engine — injected only while the plugin module is imported ───────────

_events = []        # every stored event, in order
_store_names = []   # agent_name passed to store_event, per stored event

_MOCKED = ("aiss", "aiss.identity_session", "aiss.bridge_protocol")


def _build_mocks():
    global _events, _store_names
    _events = []
    _store_names = []

    aiss_mod = types.ModuleType("aiss")
    aiss_mod.generate_keypair = lambda: (b"priv" * 8, b"pub" * 8)
    aiss_mod.derive_agent_id = lambda pub: "AGENT_" + hashlib.sha256(pub).hexdigest()[:12]

    def stamp_event(private_key, agent_id, payload, previous_hash=None,
                    nonce=None, timestamp=None):
        return {
            "version":       "AISS-1.0",
            "agent_id":      agent_id,
            "timestamp":     timestamp or int(time.time()),
            "nonce":         nonce or uuid.uuid4().hex,
            "payload":       payload,
            "previous_hash": previous_hash,
            "signature":     "mocksig",
        }

    def store_event(event, agent_name=None, session=None, base_dir=None):
        _events.append(event)
        _store_names.append(agent_name)

    def compute_event_hash(event):
        return hashlib.sha256(
            json.dumps(event, sort_keys=True, default=str).encode()
        ).hexdigest()

    def load_events(month=None, agent_id=None, agent_name=None,
                    session=None, base_dir=None):
        return [e for e in _events if agent_id is None or e["agent_id"] == agent_id]

    aiss_mod.stamp_event = stamp_event
    aiss_mod.store_event = store_event
    aiss_mod.compute_event_hash = compute_event_hash
    aiss_mod.load_events = load_events

    ident_mod = types.ModuleType("aiss.identity_session")

    class IdentitySession:
        def unlock_from_env(self):
            name = os.environ.get("PIQRYPT_AGENT_NAME")
            if name == "missing-agent":
                raise FileNotFoundError("Agent introuvable")
            self.agent_id = "AGENT_PERSISTENT"
            self.private_key = b"key!" * 8
            return self

    ident_mod.IdentitySession = IdentitySession

    bp_mod = types.ModuleType("aiss.bridge_protocol")

    class _BP:
        def __init__(self, agent_name="agent", memory_depth=10, **kwargs):
            self._agent_name = agent_name
            self._last_injection_ts = 0

        def on_session_start(self):
            return ""

        def on_session_update(self):
            return ""

    bp_mod.BridgeProtocol = _BP
    aiss_mod.identity_session = ident_mod
    aiss_mod.bridge_protocol = bp_mod

    return {
        "aiss": aiss_mod,
        "aiss.identity_session": ident_mod,
        "aiss.bridge_protocol": bp_mod,
    }


def _load_plugin_module():
    """Import the plugin with mocks in place, then restore sys.modules."""
    saved = {name: sys.modules.get(name) for name in _MOCKED}
    sys.modules.update(_build_mocks())
    try:
        import importlib.util as util
        import pathlib
        spec = util.spec_from_file_location(
            "piqrypt_hermes_plugin",
            pathlib.Path(__file__).parent / "__init__.py",
        )
        module = util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for name, previous in saved.items():
            if previous is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous


_plugin_mod = _load_plugin_module()
assert _plugin_mod._PIQRYPT_AVAILABLE, "plugin did not pick up the mocked engine"


# ── Hermes call convention ────────────────────────────────────────────────────

def call_like_hermes(callback, **payload):
    """
    Invoke a hook the way Hermes does (hermes_cli/plugins_dispatch.py,
    `_hook_callback_kwargs` + `callback(**kwargs)`): keyword arguments only;
    a callback with **kwargs receives the whole payload, a narrow signature only
    the names it declares. Exceptions propagate (Hermes turns them into a block
    directive for pre_tool_call).
    """
    params = inspect.signature(callback).parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        kwargs = dict(payload)
    else:
        ok = (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
        kwargs = {k: v for k, v in payload.items()
                  if k in params and params[k].kind in ok}
    return callback(**kwargs)


def pre_payload(tool="terminal", args=None, call_id="call_1"):
    """Payload of Hermes' pre_tool_call (agent/tool_executor + hermes_cli/plugins)."""
    return dict(
        tool_name=tool,
        args={"command": "ls"} if args is None else args,
        task_id="t1", session_id="s1", tool_call_id=call_id,
        turn_id="u1", api_request_id="r1", middleware_trace=[],
    )


def post_payload(tool="terminal", args=None, result="ok", call_id="call_1"):
    """Payload of Hermes' post_tool_call (model_tools._emit_post_tool_call_hook)."""
    return dict(
        pre_payload(tool, args, call_id),
        result=result, duration_ms=3, status="ok",
        error_type=None, error_message=None,
    )


class MockHermesCtx:
    """Simulates the Hermes plugin context object passed to register()."""

    def __init__(self):
        self.hooks: dict = {}

    def register_hook(self, event: str, callback):
        self.hooks[event] = callback


def _types():
    return [e["payload"]["event_type"] for e in _events]


# ══════════════════════════════════════════════════════════════════════════════
# Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestPiQryptHermesPlugin(unittest.TestCase):

    def setUp(self):
        _events.clear()
        _store_names.clear()
        self._env = {k: os.environ.pop(k, None)
                     for k in ("PIQRYPT_AGENT_NAME", "PIQRYPT_IDENTITY_FILE")}
        # Reset singleton between tests so each test gets a fresh plugin
        _plugin_mod._plugin = None
        self.plugin_mod = _plugin_mod

    def tearDown(self):
        for k, v in self._env.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)

    def _register(self):
        ctx = MockHermesCtx()
        self.plugin_mod.register(ctx)
        return ctx

    # ── 1. Registration ───────────────────────────────────────────────────────

    def test_register_hooks_all_present(self):
        ctx = self._register()
        expected = {
            "on_session_start",
            "pre_llm_call",
            "pre_tool_call",
            "post_tool_call",
            "on_session_end",
        }
        self.assertEqual(set(ctx.hooks.keys()), expected)

    # ── 2. Plugin load stamps agent_initialized ───────────────────────────────

    def test_register_stamps_agent_initialized(self):
        self._register()
        self.assertIn("agent_initialized", _types())

    # ── 3. pre_tool_call stamps tool_intent ───────────────────────────────────

    def test_pre_tool_call_stamps_intent(self):
        ctx = self._register()
        _events.clear()
        call_like_hermes(ctx.hooks["pre_tool_call"], **pre_payload("bash", {"command": "ls"}))
        self.assertIn("tool_intent", _types())

    def test_pre_tool_call_hashes_params(self):
        ctx = self._register()
        _events.clear()
        call_like_hermes(ctx.hooks["pre_tool_call"], **pre_payload("bash", {"command": "ls -la"}))
        intent = next(e for e in _events if e["payload"]["event_type"] == "tool_intent")
        self.assertIn("params_hash", intent["payload"])
        self.assertNotIn("ls -la", json.dumps(intent))

    # ── 4. post_tool_call stamps tool_result ──────────────────────────────────

    def test_post_tool_call_stamps_result(self):
        ctx = self._register()
        _events.clear()
        call_like_hermes(ctx.hooks["post_tool_call"],
                         **post_payload("web_search", {"query": "piqrypt"}, "some result"))
        self.assertIn("tool_result", _types())

    def test_post_tool_call_hashes_result(self):
        ctx = self._register()
        _events.clear()
        call_like_hermes(ctx.hooks["post_tool_call"],
                         **post_payload("web_search", {}, "sensitive output"))
        result_evt = next(e for e in _events if e["payload"]["event_type"] == "tool_result")
        self.assertIn("result_hash", result_evt["payload"])
        self.assertNotIn("sensitive output", json.dumps(result_evt))

    # ── 5. intent then result for same tool ───────────────────────────────────

    def test_intent_result_order_and_correlation(self):
        ctx = self._register()
        _events.clear()
        call_like_hermes(ctx.hooks["pre_tool_call"], **pre_payload("file_read", {"path": "/tmp/x"}, "c9"))
        call_like_hermes(ctx.hooks["post_tool_call"], **post_payload("file_read", {"path": "/tmp/x"}, "contents", "c9"))
        self.assertEqual(_types(), ["tool_intent", "tool_result"])
        self.assertEqual({e["payload"]["tool_call_id"] for e in _events}, {"c9"})
        # same args -> same params_hash on both events
        self.assertEqual(_events[0]["payload"]["params_hash"], _events[1]["payload"]["params_hash"])

    # ── 6. Hermes contract: keyword `args`, hooks return None ─────────────────

    def test_tool_hooks_accept_hermes_kwargs_and_return_none(self):
        """Regression: Hermes passes `args` (not `params`); a TypeError here
        makes pre_tool_call (fail-closed in Hermes) block every tool call."""
        ctx = self._register()
        _events.clear()
        self.assertIsNone(call_like_hermes(ctx.hooks["pre_tool_call"], **pre_payload()))
        self.assertIsNone(call_like_hermes(ctx.hooks["post_tool_call"], **post_payload()))
        self.assertEqual(_types(), ["tool_intent", "tool_result"])

    def test_tool_hooks_accept_legacy_params_keyword(self):
        ctx = self._register()
        _events.clear()
        ctx.hooks["pre_tool_call"](tool_name="bash", params={"command": "ls"})
        ctx.hooks["post_tool_call"](tool_name="bash", params={"command": "ls"}, result="x")
        self.assertEqual(_types(), ["tool_intent", "tool_result"])

    def test_tool_hooks_never_raise(self):
        ctx = self._register()

        class Hostile:
            def __str__(self):
                raise RuntimeError("boom")

        self.assertIsNone(ctx.hooks["pre_tool_call"]())
        self.assertIsNone(call_like_hermes(ctx.hooks["post_tool_call"],
                                           **post_payload(result=Hostile())))

    # ── 7. pre_llm_call ───────────────────────────────────────────────────────

    def test_pre_llm_call_first_turn_no_history(self):
        ctx = self._register()
        result = call_like_hermes(
            ctx.hooks["pre_llm_call"],
            session_id="s1", task_id="t1", turn_id="u1", user_message="hi",
            conversation_history=[], is_first_turn=True, model="m", platform="cli",
        )
        if result is not None:
            self.assertIsInstance(result, dict)

    # ── 8. Session hooks ──────────────────────────────────────────────────────

    def test_session_start_and_end_stamp(self):
        ctx = self._register()
        _events.clear()
        call_like_hermes(ctx.hooks["on_session_start"], session_id="s1", model="m", platform="cli")
        call_like_hermes(ctx.hooks["on_session_end"], session_id="s1", task_id="t1", turn_id="u1",
                         completed=True, failed=False, interrupted=False, model="m", platform="cli")
        self.assertEqual(_types(), ["session_start", "session_end"])

    # ── 9. Event count tracked ────────────────────────────────────────────────

    def test_event_count_increments(self):
        ctx = self._register()
        initial = self.plugin_mod._plugin._event_count
        _events.clear()
        call_like_hermes(ctx.hooks["pre_tool_call"], **pre_payload("tool_a", {}))
        call_like_hermes(ctx.hooks["post_tool_call"], **post_payload("tool_a", {}, "ok"))
        self.assertEqual(self.plugin_mod._plugin._event_count, initial + 2)

    # ── 10. AISS profile present in all events ───────────────────────────────

    def test_aiss_profile_in_events(self):
        ctx = self._register()
        _events.clear()
        call_like_hermes(ctx.hooks["pre_tool_call"], **pre_payload("any_tool", {}))
        self.assertTrue(_events)
        for evt in _events:
            self.assertEqual(evt["payload"].get("aiss_profile"), "AISS-1")

    # ── 11. No raw content in events ─────────────────────────────────────────

    def test_no_raw_content_in_events(self):
        ctx = self._register()
        _events.clear()
        secret = "super_secret_api_key_12345"
        call_like_hermes(ctx.hooks["pre_tool_call"], **pre_payload("api_call", {"key": secret}))
        call_like_hermes(ctx.hooks["post_tool_call"],
                         **post_payload("api_call", {"key": secret}, f"result: {secret}"))
        for evt in _events:
            self.assertNotIn(secret, json.dumps(evt))

    # ── 12. Hash chain ────────────────────────────────────────────────────────

    def test_events_are_hash_chained(self):
        ctx = self._register()
        for i in range(3):
            call_like_hermes(ctx.hooks["pre_tool_call"], **pre_payload(call_id=f"c{i}"))
            call_like_hermes(ctx.hooks["post_tool_call"], **post_payload(call_id=f"c{i}"))
        self.assertGreater(len(_events), 6)
        self.assertIsNone(_events[0]["previous_hash"])
        for prev, cur in zip(_events, _events[1:]):
            self.assertEqual(cur["previous_hash"], _plugin_mod.aiss.compute_event_hash(prev))

    def test_chain_resumes_after_restart(self):
        ctx = self._register()
        call_like_hermes(ctx.hooks["pre_tool_call"], **pre_payload())
        last = _events[-1]
        # simulate a new Hermes process: fresh plugin, same identity, same store
        _plugin_mod._plugin = None
        n_before = len(_events)
        self._register()
        first_new = _events[n_before]
        self.assertEqual(first_new["payload"]["event_type"], "agent_initialized")
        self.assertEqual(first_new["previous_hash"], _plugin_mod.aiss.compute_event_hash(last))

    def test_concurrent_tool_calls_do_not_fork_chain(self):
        ctx = self._register()
        _events.clear()
        _plugin_mod._plugin._last_hash = None

        def worker(n):
            for i in range(25):
                call_like_hermes(ctx.hooks["pre_tool_call"], **pre_payload(call_id=f"w{n}-{i}"))
                call_like_hermes(ctx.hooks["post_tool_call"], **post_payload(call_id=f"w{n}-{i}"))

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(_events), 8 * 25 * 2)
        previous = [e["previous_hash"] for e in _events]
        self.assertEqual(len(previous), len(set(previous)), "two events share a previous_hash (fork)")
        for prev, cur in zip(_events, _events[1:]):
            self.assertEqual(cur["previous_hash"], _plugin_mod.aiss.compute_event_hash(prev))

    # ── 13. Identity & storage namespace ─────────────────────────────────────

    def test_ephemeral_identity_stores_under_hermes_namespace(self):
        self._register()
        self.assertTrue(_store_names)
        self.assertEqual(set(_store_names), {"hermes"})
        self.assertEqual(_events[0]["agent_id"], _plugin_mod._plugin._pq_id)

    def test_persistent_identity_uses_identity_session(self):
        os.environ["PIQRYPT_AGENT_NAME"] = "trader"
        self._register()
        self.assertEqual(_events[0]["agent_id"], "AGENT_PERSISTENT")
        self.assertEqual(set(_store_names), {"trader"})

    def test_failed_persistent_identity_falls_back_to_ephemeral(self):
        os.environ["PIQRYPT_AGENT_NAME"] = "missing-agent"
        self._register()
        self.assertTrue(_events)
        self.assertNotEqual(_events[0]["agent_id"], "AGENT_PERSISTENT")
        self.assertEqual(set(_store_names), {"hermes"})


class TestPackaging(unittest.TestCase):

    def test_root_pyproject_declares_hermes_entry_point(self):
        """`pip install piqrypt` must be enough for `hermes plugins enable piqrypt-audit`."""
        root = pathlib.Path(__file__).resolve().parents[2] / "pyproject.toml"
        if not root.is_file():
            self.skipTest("source tree not available")
        text = root.read_text(encoding="utf-8")
        self.assertRegex(
            text,
            r'\[project\.entry-points\."hermes_agent\.plugins"\]\s+piqrypt-audit\s*=\s*"bridges\.hermes"',
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

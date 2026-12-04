# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Apache License, Version 2.0.
# See bridges/LICENSE or cli/LICENSE for full terms.

"""
Real integration tests for bridges/mcp and bridges/langchain.

Collected from tests/ (not bridges/) so pytest.ini norecursedirs = bridges
does NOT exclude this file — CI will collect and run it.

No piqrypt / aiss mock.  Third-party framework packages (langchain,
langchain_core) are faked only when absent and restored afterwards.
HOME / USERPROFILE are redirected to a temp directory so the real
~/.piqrypt is never touched.
"""

import json
import os
import sys
import types
from pathlib import Path

import pytest


# ── Helpers ────────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """
    Redirect ~/.piqrypt to a per-test temp directory.

    Also patches aiss.identity_session.AGENTS_DIR / PIQRYPT_DIR, which are
    module-level constants set at first import — env-var changes alone would
    not update them on subsequent tests.
    """
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("PIQRYPT_PASSPHRASE", raising=False)

    piqrypt_dir = home / ".piqrypt"
    import aiss.identity_session as _aisess
    monkeypatch.setattr(_aisess, "PIQRYPT_DIR", piqrypt_dir)
    monkeypatch.setattr(_aisess, "AGENTS_DIR", piqrypt_dir / "agents")

    yield home


@pytest.fixture(autouse=True)
def disable_telemetry():
    """Suppress telemetry network calls during tests."""
    import aiss
    aiss.disable_telemetry()
    yield


@pytest.fixture(autouse=True)
def reset_chain_registry():
    """
    Clear the bridge chain registry between tests.
    Also flushes cached bridge module imports so each test gets a clean state
    (bridges/conftest.py may have installed a piqrypt mock before collection).
    """
    for key in list(sys.modules.keys()):
        if key in ("bridges._runtime", "bridges.mcp", "bridges.langchain",
                   "bridges.langchain.__init__"):
            del sys.modules[key]
    yield
    for key in list(sys.modules.keys()):
        if key in ("bridges._runtime", "bridges.mcp", "bridges.langchain"):
            del sys.modules[key]


def _make_langchain_core_mocks():
    """Install minimal langchain_core stubs if not installed. Returns list of keys added."""
    added = []

    if "langchain_core" not in sys.modules:
        lc_core = types.ModuleType("langchain_core")
        lc_core_cb = types.ModuleType("langchain_core.callbacks")
        lc_core_out = types.ModuleType("langchain_core.outputs")

        class BaseCallbackHandler:
            def on_llm_start(self, *a, **kw): pass
            def on_llm_end(self, *a, **kw): pass
            def on_llm_error(self, *a, **kw): pass
            def on_chain_start(self, *a, **kw): pass
            def on_chain_end(self, *a, **kw): pass
            def on_chain_error(self, *a, **kw): pass
            def on_tool_start(self, *a, **kw): pass
            def on_tool_end(self, *a, **kw): pass
            def on_tool_error(self, *a, **kw): pass
            def on_agent_action(self, *a, **kw): pass
            def on_agent_finish(self, *a, **kw): pass

        from unittest.mock import MagicMock
        class LLMResult:
            def __init__(self, generations=None):
                self.generations = generations or [[MagicMock(text="mock")]]

        lc_core_cb.BaseCallbackHandler = BaseCallbackHandler
        lc_core_out.LLMResult = LLMResult
        lc_core.callbacks = lc_core_cb
        lc_core.outputs = lc_core_out

        for k in ["langchain_core", "langchain_core.callbacks", "langchain_core.outputs"]:
            sys.modules[k] = {"langchain_core": lc_core,
                               "langchain_core.callbacks": lc_core_cb,
                               "langchain_core.outputs": lc_core_out}[k]
            added.append(k)

    return added


def _create_agent(name: str, home: Path) -> dict:
    """Create a registered agent in home/.piqrypt/ and return its identity dict."""
    import aiss.identity_session as _aisess
    from aiss.identity import create_agent_identity
    # base_dir must match what IdentitySession will use (the patched PIQRYPT_DIR parent)
    piqrypt_dir = str(_aisess.PIQRYPT_DIR)
    return create_agent_identity(agent_name=name, base_dir=piqrypt_dir)


# ── MCP bridge tests ───────────────────────────────────────────────────────────

class TestMCPBridge:
    """Real tests for bridges/mcp — no piqrypt mock."""

    def test_ephemeral_identity_stamps_events(self, isolated_home):
        """Ephemeral identity: 3 events stamped, chain verifies."""
        from bridges.mcp import AuditedMCPClient
        import aiss

        client = AuditedMCPClient()
        client._stamp("test_event", {"step": 1})
        client._stamp("test_event", {"step": 2})
        client._stamp("test_event", {"step": 3})

        assert client.audit_event_count == 3
        events = aiss.load_events(agent_id=client.piqrypt_id)
        assert len(events) == 3
        identity = aiss.export_identity(client.piqrypt_id, client._pub)
        assert aiss.verify_chain(events, identity) is True

    def test_explicit_key_stamps_events(self, isolated_home):
        """Explicit private_key + agent_id: stamps and chain verifies."""
        import aiss
        from bridges import _runtime

        priv, pub = aiss.generate_keypair()
        agent_id = aiss.derive_agent_id(pub)
        # Build chain directly with explicit keys
        chain = _runtime.get_chain(agent_id, None, priv, pub)
        chain.stamp({"event_type": "ping", "n": 1})
        chain.stamp({"event_type": "ping", "n": 2})
        chain.stamp({"event_type": "ping", "n": 3})

        events = aiss.load_events(agent_id=agent_id)
        identity = aiss.export_identity(agent_id, pub)
        assert aiss.verify_chain(events, identity) is True

    def test_identity_by_name(self, isolated_home):
        """identity_file='agent_name' resolves a registered agent."""
        _create_agent("mcp_named", isolated_home)
        from bridges.mcp import AuditedMCPClient
        import aiss

        client = AuditedMCPClient(identity_file="mcp_named")
        for i in range(3):
            client._stamp("test", {"i": i})

        events = aiss.load_events(agent_id=client.piqrypt_id, agent_name="mcp_named")
        assert len(events) == 3
        identity = aiss.export_identity(client.piqrypt_id, client._pub)
        assert aiss.verify_chain(events, identity) is True

    def test_identity_by_exported_file(self, isolated_home, tmp_path):
        """identity_file='path.json' (from --output) resolves to the right agent."""
        identity_dict = _create_agent("mcp_file_agent", isolated_home)
        # Simulate what piqrypt identity create --output writes
        output_path = tmp_path / "mcp_agent.json"
        output_path.write_text(
            json.dumps({"agent_id": identity_dict["agent_id"],
                        "agent_name": "mcp_file_agent"}),
            encoding="utf-8",
        )

        from bridges.mcp import AuditedMCPClient
        import aiss

        client = AuditedMCPClient(identity_file=str(output_path))
        for i in range(3):
            client._stamp("file_event", {"i": i})

        events = aiss.load_events(agent_id=client.piqrypt_id, agent_name="mcp_file_agent")
        assert len(events) == 3
        identity = aiss.export_identity(client.piqrypt_id, client._pub)
        assert aiss.verify_chain(events, identity) is True

    def test_resume_after_restart(self, isolated_home):
        """Second chain instance resumes from the same events (no fork)."""
        import aiss
        from bridges import _runtime

        priv, pub = aiss.generate_keypair()
        agent_id = aiss.derive_agent_id(pub)

        chain1 = _runtime.get_chain(agent_id, None, priv, pub)
        chain1.stamp({"event_type": "first"})
        chain1.stamp({"event_type": "second"})
        hash_after_2 = chain1.last_hash()

        # Simulate restart: clear registry and create a new Chain
        _runtime._reset_registry_for_tests()
        chain2 = _runtime.get_chain(agent_id, None, priv, pub)
        # Must resume to hash_after_2
        assert chain2.last_hash() == hash_after_2

        chain2.stamp({"event_type": "third"})
        events = aiss.load_events(agent_id=agent_id)
        assert len(events) == 3
        identity = aiss.export_identity(agent_id, pub)
        assert aiss.verify_chain(events, identity) is True

    def test_two_instances_do_not_fork(self, isolated_home):
        """Two bridge objects on the same identity share one Chain (no fork)."""
        import aiss
        from bridges import _runtime

        priv, pub = aiss.generate_keypair()
        agent_id = aiss.derive_agent_id(pub)

        chain_a = _runtime.get_chain(agent_id, None, priv, pub)
        chain_b = _runtime.get_chain(agent_id, None, priv, pub)

        assert chain_a is chain_b  # same object

        chain_a.stamp({"event_type": "from_a"})
        chain_b.stamp({"event_type": "from_b"})
        chain_a.stamp({"event_type": "from_a_again"})

        events = aiss.load_events(agent_id=agent_id)
        assert len(events) == 3
        identity = aiss.export_identity(agent_id, pub)
        assert aiss.verify_chain(events, identity) is True

    def test_export_file_written_and_readable(self, isolated_home, tmp_path):
        """export_audit writes a valid JSON file."""
        import aiss
        from bridges import _runtime

        priv, pub = aiss.generate_keypair()
        agent_id = aiss.derive_agent_id(pub)
        chain = _runtime.get_chain(agent_id, None, priv, pub)
        for i in range(3):
            chain.stamp({"event_type": "export_test", "i": i})

        out = str(tmp_path / "audit.json")
        chain.export(out)

        assert Path(out).exists()
        data = json.loads(Path(out).read_text(encoding="utf-8"))
        assert data["spec"].startswith("AISS-")
        assert len(data["events"]) == 3
        assert data["agent_identity"]["agent_id"] == agent_id

    def test_unknown_identity_raises(self, isolated_home):
        """Unknown identity_file raises ValueError, never falls back to ephemeral."""
        from bridges.mcp import AuditedMCPClient
        with pytest.raises((ValueError, Exception)) as exc_info:
            AuditedMCPClient(identity_file="nonexistent_agent_xyz")
        assert "nonexistent_agent_xyz" in str(exc_info.value).lower() or \
               "cannot" in str(exc_info.value).lower() or \
               "not found" in str(exc_info.value).lower() or \
               "introuvable" in str(exc_info.value).lower()


# ── LangChain bridge tests ─────────────────────────────────────────────────────

class TestLangChainBridge:
    """Real tests for bridges/langchain — no piqrypt mock."""

    @pytest.fixture(autouse=True)
    def langchain_core_stubs(self):
        """Install langchain_core stubs if absent; restore sys.modules afterwards."""
        added = _make_langchain_core_mocks()
        # Remove bridge module cache so it re-imports with stubs
        for mod_key in list(sys.modules.keys()):
            if "bridges.langchain" in mod_key or mod_key == "bridges.langchain":
                del sys.modules[mod_key]
        yield
        for key in added:
            sys.modules.pop(key, None)
        for mod_key in list(sys.modules.keys()):
            if "bridges.langchain" in mod_key or mod_key == "bridges.langchain":
                del sys.modules[mod_key]

    def test_ephemeral_stamps_events(self, isolated_home):
        """Ephemeral handler: 3 events (init + 2 manual), chain verifies."""
        from bridges.langchain import PiQryptCallbackHandler
        import aiss

        handler = PiQryptCallbackHandler()
        # __init__ stamps one event; stamp 2 more
        handler._stamp({"event_type": "ping", "n": 1})
        handler._stamp({"event_type": "ping", "n": 2})

        assert handler.audit_event_count == 3
        events = aiss.load_events(agent_id=handler.piqrypt_id)
        assert len(events) == 3
        identity = aiss.export_identity(handler.piqrypt_id, handler._pub)
        assert aiss.verify_chain(events, identity) is True

    def test_explicit_key_stamps_events(self, isolated_home):
        """Explicit private_key + agent_id stamps and verifies."""
        import aiss
        from bridges.langchain import PiQryptCallbackHandler

        priv, pub = aiss.generate_keypair()
        agent_id = aiss.derive_agent_id(pub)
        handler = PiQryptCallbackHandler(private_key=priv, agent_id=agent_id)
        handler._stamp({"event_type": "explicit_key_test"})
        handler._stamp({"event_type": "explicit_key_test_2"})

        events = aiss.load_events(agent_id=agent_id)
        identity = aiss.export_identity(agent_id, pub)
        assert aiss.verify_chain(events, identity) is True

    def test_identity_by_name(self, isolated_home):
        """identity_file='agent_name' resolves a registered agent."""
        _create_agent("lc_named", isolated_home)
        from bridges.langchain import PiQryptCallbackHandler
        import aiss

        handler = PiQryptCallbackHandler(identity_file="lc_named")
        handler._stamp({"event_type": "named_test"})
        handler._stamp({"event_type": "named_test_2"})

        events = aiss.load_events(agent_id=handler.piqrypt_id, agent_name="lc_named")
        assert len(events) >= 3  # init event + 2 manual
        identity = aiss.export_identity(handler.piqrypt_id, handler._pub)
        assert aiss.verify_chain(events, identity) is True

    def test_identity_by_exported_file(self, isolated_home, tmp_path):
        """identity_file='path.json' resolves to the right agent."""
        identity_dict = _create_agent("lc_file_agent", isolated_home)
        output_path = tmp_path / "lc_agent.json"
        output_path.write_text(
            json.dumps({"agent_id": identity_dict["agent_id"],
                        "agent_name": "lc_file_agent"}),
            encoding="utf-8",
        )

        from bridges.langchain import PiQryptCallbackHandler
        import aiss

        handler = PiQryptCallbackHandler(identity_file=str(output_path))
        handler._stamp({"event_type": "file_test"})
        handler._stamp({"event_type": "file_test_2"})

        events = aiss.load_events(agent_id=handler.piqrypt_id, agent_name="lc_file_agent")
        assert len(events) >= 3
        identity = aiss.export_identity(handler.piqrypt_id, handler._pub)
        assert aiss.verify_chain(events, identity) is True

    def test_resume_after_restart(self, isolated_home):
        """Handler resumes from stored events, chain remains valid."""
        import aiss
        from bridges import _runtime

        priv, pub = aiss.generate_keypair()
        agent_id = aiss.derive_agent_id(pub)

        chain1 = _runtime.get_chain(agent_id, None, priv, pub)
        chain1.stamp({"event_type": "pre_restart"})
        chain1.stamp({"event_type": "pre_restart_2"})
        hash_after = chain1.last_hash()

        _runtime._reset_registry_for_tests()
        chain2 = _runtime.get_chain(agent_id, None, priv, pub)
        assert chain2.last_hash() == hash_after

        chain2.stamp({"event_type": "post_restart"})
        events = aiss.load_events(agent_id=agent_id)
        assert len(events) == 3
        identity = aiss.export_identity(agent_id, pub)
        assert aiss.verify_chain(events, identity) is True

    def test_two_instances_do_not_fork(self, isolated_home):
        """Two handlers for same identity share one Chain."""
        import aiss
        from bridges import _runtime

        priv, pub = aiss.generate_keypair()
        agent_id = aiss.derive_agent_id(pub)

        chain_a = _runtime.get_chain(agent_id, None, priv, pub)
        chain_b = _runtime.get_chain(agent_id, None, priv, pub)
        assert chain_a is chain_b

        chain_a.stamp({"event_type": "a"})
        chain_b.stamp({"event_type": "b"})
        chain_a.stamp({"event_type": "c"})

        events = aiss.load_events(agent_id=agent_id)
        assert len(events) == 3
        identity = aiss.export_identity(agent_id, pub)
        assert aiss.verify_chain(events, identity) is True

    def test_export_file_written_and_readable(self, isolated_home, tmp_path):
        """export_audit writes a valid JSON file."""
        from bridges.langchain import PiQryptCallbackHandler
        import aiss

        handler = PiQryptCallbackHandler()
        handler._stamp({"event_type": "e1"})
        handler._stamp({"event_type": "e2"})

        out = str(tmp_path / "lc_audit.json")
        handler.export_audit(out)

        data = json.loads(Path(out).read_text(encoding="utf-8"))
        assert data["spec"].startswith("AISS-")
        assert len(data["events"]) >= 3
        assert data["agent_identity"]["agent_id"] == handler.piqrypt_id

    def test_unknown_identity_raises(self, isolated_home):
        """Unknown identity_file raises, never falls back to ephemeral."""
        from bridges.langchain import PiQryptCallbackHandler
        with pytest.raises((ValueError, Exception)) as exc_info:
            PiQryptCallbackHandler(identity_file="ghost_agent_xyz")
        err = str(exc_info.value).lower()
        assert any(w in err for w in ("ghost_agent_xyz", "cannot", "not found", "introuvable"))

    def test_verify_chain_true_after_multiple_events(self, isolated_home):
        """verify_chain returns True after handler processes multiple callbacks."""
        from bridges.langchain import PiQryptCallbackHandler
        import aiss
        from unittest.mock import MagicMock

        handler = PiQryptCallbackHandler()
        # Simulate LLM callbacks
        handler.on_llm_start({"name": "gpt-test"}, ["prompt"])
        lc_out = sys.modules["langchain_core.outputs"]
        handler.on_llm_end(lc_out.LLMResult())
        handler.on_chain_start({"name": "my_chain"}, {"input": "hello"})
        handler.on_chain_end({"output": "world"})

        events = aiss.load_events(agent_id=handler.piqrypt_id)
        assert len(events) >= 5  # init + 4 callbacks
        identity = aiss.export_identity(handler.piqrypt_id, handler._pub)
        assert aiss.verify_chain(events, identity) is True

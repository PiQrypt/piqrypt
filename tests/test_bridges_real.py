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

No piqrypt / aiss mock.  The LangChain tests use the real langchain-core and are
skipped when it is not installed.
HOME / USERPROFILE are redirected to a temp directory so the real
~/.piqrypt is never touched.
"""

import json
import os
import sys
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
    def real_langchain_core(self):
        """Require the real langchain-core; flush the bridge import cache."""
        pytest.importorskip("langchain_core")
        yield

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
        from langchain_core.outputs import LLMResult

        handler = PiQryptCallbackHandler()
        # Simulate LLM callbacks
        handler.on_llm_start({"name": "gpt-test"}, ["prompt"])
        handler.on_llm_end(LLMResult(generations=[[]]))
        handler.on_chain_start({"name": "my_chain"}, {"input": "hello"})
        handler.on_chain_end({"output": "world"})

        events = aiss.load_events(agent_id=handler.piqrypt_id)
        assert len(events) >= 5  # init + 4 callbacks
        identity = aiss.export_identity(handler.piqrypt_id, handler._pub)
        assert aiss.verify_chain(events, identity) is True

    def test_on_start_hooks_accept_serialized_none(self, isolated_home):
        """LangChain may pass serialized=None; no hook may raise."""
        from bridges.langchain import PiQryptCallbackHandler
        handler = PiQryptCallbackHandler()
        handler.on_llm_start(None, ["p"])
        handler.on_chain_start(None, {"a": 1})
        handler.on_tool_start(None, "x")

    def test_readme_snippet_on_runnable_lambda(self, isolated_home):
        """README usage: chain_start and chain_end stored, no callback error."""
        _create_agent("lc_readme", isolated_home)
        from langchain_core.runnables import RunnableLambda
        from bridges.langchain import PiQryptCallbackHandler
        import aiss

        handler = PiQryptCallbackHandler(identity_file="lc_readme")
        assert handler.raise_error is True
        out = RunnableLambda(lambda x: {"y": x["x"]}).invoke(
            {"x": 1}, config={"callbacks": [handler]})
        assert out == {"y": 1}

        events = aiss.load_events(agent_id=handler.piqrypt_id, agent_name="lc_readme")
        types_ = [e["payload"]["event_type"] for e in events]
        assert "chain_start" in types_ and "chain_end" in types_
        identity = aiss.export_identity(handler.piqrypt_id, handler._pub)
        assert aiss.verify_chain(events, identity) is True

    def test_blocked_tool_is_not_executed(self, isolated_home):
        """A gate refusal must stop the tool, and no tool_end is stored."""
        from langchain_core.tools import tool
        from bridges.langchain import PiQryptCallbackHandler
        import aiss

        ran = []

        @tool
        def danger(q: str) -> str:
            """Dangerous tool."""
            ran.append(q)
            return "done"

        handler = PiQryptCallbackHandler()
        handler.on_action_gate = lambda action: False
        with pytest.raises(RuntimeError):
            danger.invoke({"q": "x"}, config={"callbacks": [handler]})

        assert ran == []
        types_ = [e["payload"]["event_type"]
                  for e in aiss.load_events(agent_id=handler.piqrypt_id)]
        assert "tool_blocked_by_trustgate" in types_
        assert "tool_end" not in types_

    def test_memory_injected_on_second_start_and_gate_name(self, isolated_home, monkeypatch):
        """identity_file with no agent_name: memory and gate use the store name."""
        _create_agent("lc_mem", isolated_home)
        from bridges.langchain import PiQryptCallbackHandler

        first = PiQryptCallbackHandler(identity_file="lc_mem")
        assert first._agent_name == "lc_mem"
        first._stamp({"event_type": "something_done"})

        second = PiQryptCallbackHandler(identity_file="lc_mem")
        assert second._agent_name == "lc_mem"
        assert "something_done" in second.memory_context

        pe = pytest.importorskip("trustgate.policy_engine")
        seen = []

        class _Out:
            outcome = "ALLOW"
            reason = ""

        dec = pytest.importorskip("trustgate.decision")

        class _Ctx:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        monkeypatch.setattr(dec, "EvaluationContext", _Ctx)
        monkeypatch.setattr(pe, "evaluate", lambda ctx, policy: seen.append(ctx) or _Out())
        monkeypatch.setattr(second, "_load_policy", lambda: object())
        second.on_tool_start({"name": "t"}, "in")
        assert seen and seen[0].agent_name == "lc_mem"

    def test_audited_agent_executor_pre_1_0(self, isolated_home):
        """AuditedAgentExecutor with a real langchain < 1.0 (AgentExecutor present)."""
        agents = pytest.importorskip("langchain.agents")
        if not hasattr(agents, "AgentExecutor"):
            pytest.skip("langchain >= 1.0 has no AgentExecutor")
        from langchain_core.language_models.fake import FakeListLLM
        from langchain_core.prompts import PromptTemplate
        from langchain_core.tools import tool
        from bridges.langchain import AuditedAgentExecutor
        import aiss

        @tool
        def echo(q: str) -> str:
            """echo"""
            return q

        llm = FakeListLLM(responses=["Thought: done" + chr(10) + "Final Answer: ok"])
        prompt = PromptTemplate.from_template("{tools}{tool_names}{input}{agent_scratchpad}")
        agent = agents.create_react_agent(llm, [echo], prompt)
        ex = AuditedAgentExecutor(agent=agent, tools=[echo])
        assert ex.invoke({"input": "hi"})["output"] == "ok"
        events = aiss.load_events(agent_id=ex.piqrypt_id)
        assert [e["payload"]["event_type"] for e in events] == [
            "executor_invoke", "executor_complete"]
        assert aiss.verify_chain(events, aiss.export_identity(ex.piqrypt_id, ex._pub)) is True

    def test_explicit_key_agent_name(self, isolated_home):
        """Explicit key path: with no agent_name the name falls back to the agent_id."""
        import aiss
        from bridges.langchain import PiQryptCallbackHandler
        priv, pub = aiss.generate_keypair()
        aid = aiss.derive_agent_id(pub)
        assert PiQryptCallbackHandler(private_key=priv, agent_id=aid)._agent_name == aid


# ── Runtime / MCP strictness ───────────────────────────────────────────────────

class TestRuntimeStrictness:

    def test_key_without_agent_id_raises(self, isolated_home):
        import aiss
        from bridges import _runtime
        priv, pub = aiss.generate_keypair()
        with pytest.raises(ValueError):
            _runtime.resolve_identity(private_key=priv)
        with pytest.raises(ValueError):
            _runtime.resolve_identity(agent_id=aiss.derive_agent_id(pub))

    def test_mismatched_agent_id_raises(self, isolated_home):
        import aiss
        from bridges import _runtime
        priv, _ = aiss.generate_keypair()
        _, other_pub = aiss.generate_keypair()
        with pytest.raises(ValueError):
            _runtime.resolve_identity(private_key=priv,
                                      agent_id=aiss.derive_agent_id(other_pub))

    def test_json_agent_id_must_match(self, isolated_home, tmp_path):
        _create_agent("rt_match", isolated_home)
        from bridges import _runtime
        f = tmp_path / "id.json"
        f.write_text(json.dumps({"agent_name": "rt_match", "agent_id": "WRONG"}),
                     encoding="utf-8")
        with pytest.raises(ValueError):
            _runtime.resolve_identity(identity_file=str(f))

    def test_unreadable_history_raises(self, isolated_home, monkeypatch):
        import aiss
        from bridges import _runtime
        priv, pub = aiss.generate_keypair()
        aid = aiss.derive_agent_id(pub)

        def boom(**kw):
            raise OSError("disk unreadable")

        monkeypatch.setattr(_runtime._pq, "load_last_event", boom)
        with pytest.raises(RuntimeError, match="unreadable"):
            _runtime.get_chain(aid, None, priv, pub)

    def test_threaded_payload_links_equal_previous_hash(self, isolated_home):
        import threading
        import aiss
        from bridges.mcp import AuditedMCPClient

        client = AuditedMCPClient()
        n_threads, per = 8, 10

        def work():
            for i in range(per):
                client._stamp("t", {"i": i})

        ts = [threading.Thread(target=work) for _ in range(n_threads)]
        [t.start() for t in ts]
        [t.join() for t in ts]

        events = aiss.load_events(agent_id=client.piqrypt_id)
        assert len(events) == n_threads * per
        linked = [e for e in events if "previous_event_hash" in e["payload"]]
        assert len(linked) == len(events) - 1
        assert all(e["payload"]["previous_event_hash"] == e["previous_hash"] for e in linked)
        identity = aiss.export_identity(client.piqrypt_id, client._pub)
        assert aiss.verify_chain(events, identity) is True


class TestPassphraseIdentity:

    def _make(self, isolated_home):
        import aiss.identity_session as _aisess
        from aiss.identity import create_agent_identity
        create_agent_identity(agent_name="secured", passphrase="s3cret-pass",
                              base_dir=str(_aisess.PIQRYPT_DIR))

    def test_missing_passphrase_raises(self, isolated_home):
        self._make(isolated_home)
        from bridges import _runtime
        with pytest.raises(ValueError):
            _runtime.resolve_identity(identity_file="secured")

    def test_wrong_passphrase_raises(self, isolated_home, monkeypatch):
        self._make(isolated_home)
        from bridges import _runtime
        monkeypatch.setenv("PIQRYPT_PASSPHRASE", "not-it")
        with pytest.raises(ValueError):
            _runtime.resolve_identity(identity_file="secured")

    def test_correct_passphrase_stamps_and_verifies(self, isolated_home, monkeypatch):
        self._make(isolated_home)
        import aiss
        monkeypatch.setenv("PIQRYPT_PASSPHRASE", "s3cret-pass")
        from bridges.mcp import AuditedMCPClient
        client = AuditedMCPClient(identity_file="secured")
        client._stamp("a", {})
        client._stamp("b", {})
        events = aiss.load_events(agent_id=client.piqrypt_id, agent_name="secured")
        identity = aiss.export_identity(client.piqrypt_id, client._pub)
        assert aiss.verify_chain(events, identity) is True

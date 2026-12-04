# SPDX-License-Identifier: Elastic-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Elastic License 2.0 (ELv2).
# You may not provide this software as a hosted or managed service
# to third parties without a commercial license.
# Commercial license: contact@piqrypt.com

"""
Sûreté des fichiers d'état : verrou, écriture atomique, lecture stricte, et leur emploi par
memory, agent_registry, a2a, anomaly_monitor et tsi_engine. Aucun mock de aiss.
Le home est redirigé : le vrai ~/.piqrypt n'est jamais touché.
"""

import json
import os
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    pd = h / ".piqrypt"
    import aiss.agent_registry as reg
    import aiss.license as lic
    import aiss.memory as mem
    import aiss.tsi_engine as tsi
    monkeypatch.setattr(mem, "PIQRYPT_DIR", pd)
    monkeypatch.setattr(mem, "EVENTS_PLAIN_DIR", pd / "events" / "plain")
    monkeypatch.setattr(mem, "EVENTS_ENC_DIR", pd / "events" / "encrypted")
    monkeypatch.setattr(reg, "PIQRYPT_DIR", pd)
    monkeypatch.setattr(reg, "AGENTS_DIR", pd / "agents")
    monkeypatch.setattr(reg, "REGISTRY_FILE", pd / "registry.json")
    monkeypatch.setattr(tsi, "PIQRYPT_DIR", pd)
    monkeypatch.setattr(tsi, "TSI_DIR", pd / "tsi")
    monkeypatch.setattr(lic, "is_pro", lambda: False)
    return h


def _child_env(home):
    env = dict(os.environ)
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    env["PYTHONPATH"] = str(REPO_ROOT)
    env["PYTHONUTF8"] = "1"
    return env


def _run_child(code, home, *args):
    return subprocess.Popen(
        [sys.executable, "-c", textwrap.dedent(code), *map(str, args)],
        env=_child_env(home), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )


# ── Primitives ─────────────────────────────────────────────────────────────────

class TestPrimitives:

    def test_read_missing_is_empty(self, tmp_path):
        from aiss import statefile
        assert statefile.read_json_strict(tmp_path / "nope.json", list, list) == []

    def test_read_corrupt_or_wrong_type_raises_and_file_untouched(self, tmp_path):
        from aiss import statefile
        f = tmp_path / "s.json"
        f.write_bytes(b'[{"a": 1}, {"b"')
        before = f.read_bytes()
        with pytest.raises(statefile.StateFileUnreadable):
            statefile.read_json_strict(f, list, list)
        assert f.read_bytes() == before

        f.write_bytes(b'{"a": 1}')
        with pytest.raises(statefile.StateFileUnreadable):
            statefile.read_json_strict(f, list, list)
        assert f.read_bytes() == b'{"a": 1}'

    def test_atomic_write_roundtrip_leaves_no_temporary(self, tmp_path):
        from aiss import statefile
        f = tmp_path / "s.json"
        statefile.atomic_write_json(f, [1, 2, 3])
        statefile.atomic_write_json(f, [1, 2, 3, 4])
        assert json.loads(f.read_text(encoding="utf-8")) == [1, 2, 3, 4]
        assert [p.name for p in tmp_path.iterdir()] == ["s.json"]

    def test_lock_is_reentrant_in_a_thread(self, tmp_path):
        from aiss import statefile
        f = tmp_path / "s.json"
        with statefile.locked(f, timeout=1):
            with statefile.locked(f, timeout=1):
                pass

    def test_lock_times_out_across_threads(self, tmp_path):
        from aiss import statefile
        f = tmp_path / "s.json"
        held, release = threading.Event(), threading.Event()

        def holder():
            with statefile.locked(f):
                held.set()
                release.wait(5)

        t = threading.Thread(target=holder)
        t.start()
        assert held.wait(5)
        try:
            with pytest.raises(statefile.StateLockTimeout):
                with statefile.locked(f, timeout=0.2):
                    pass
        finally:
            release.set()
            t.join()

    def test_lock_times_out_across_processes(self, tmp_path, home):
        from aiss import statefile
        f = tmp_path / "s.json"
        ready = tmp_path / "ready"
        child = _run_child(
            """
            import sys, time
            from pathlib import Path
            from aiss import statefile
            with statefile.locked(sys.argv[1]):
                Path(sys.argv[2]).write_text("x")
                time.sleep(4)
            """, home, f, ready)
        try:
            deadline = time.time() + 20
            while not ready.exists() and time.time() < deadline:
                time.sleep(0.05)
            assert ready.exists(), child.communicate()
            with pytest.raises(statefile.StateLockTimeout):
                with statefile.locked(f, timeout=0.3):
                    pass
        finally:
            child.communicate(timeout=30)
        with statefile.locked(f, timeout=5):
            pass


# ── memory ─────────────────────────────────────────────────────────────────────

def _events(n, tag="k"):
    import aiss
    priv, pub = aiss.generate_keypair()
    aid = aiss.derive_agent_id(pub)
    out, prev = [], None
    for i in range(n):
        e = aiss.stamp_event(priv, aid, {"tag": tag, "i": i}, previous_hash=prev)
        prev = aiss.compute_event_hash(e)
        out.append(e)
    return priv, aid, out


class TestMemoryStore:

    def test_truncated_month_file_refuses_store_and_stays_intact(self, home):
        import aiss.memory as mem
        from aiss import statefile
        _, _, evs = _events(6)
        for e in evs[:5]:
            mem.store_event(e, agent_name="t1")
        f = next(mem._get_dirs("t1")[0].glob("*.json"))
        f.write_bytes(f.read_bytes()[:-20])
        before = f.read_bytes()
        with pytest.raises(statefile.StateFileUnreadable):
            mem.store_event(evs[5], agent_name="t1")
        assert f.read_bytes() == before

    def test_tolerant_load_ignores_but_strict_load_raises(self, home):
        import aiss.memory as mem
        from aiss import statefile
        _, _, evs = _events(2)
        for e in evs:
            mem.store_event(e, agent_name="t2")
        f = next(mem._get_dirs("t2")[0].glob("*.json"))
        f.write_bytes(f.read_bytes()[:-5])
        assert mem.load_events(agent_name="t2") == []
        with pytest.raises(statefile.StateFileUnreadable):
            mem.load_events(agent_name="t2", strict=True)

    def test_base_dir_branch_refuses_corrupt_file(self, home, tmp_path):
        import aiss.memory as mem
        from aiss import statefile
        base = tmp_path / "base"
        _, _, evs = _events(3)
        mem.store_event(evs[0], base_dir=str(base))
        f = next((base / "events" / "plain").glob("*.json"))
        f.write_bytes(f.read_bytes()[:-3])
        before = f.read_bytes()
        with pytest.raises(statefile.StateFileUnreadable):
            mem.store_event(evs[1], base_dir=str(base))
        assert f.read_bytes() == before

    def test_four_processes_lose_no_event(self, home):
        import aiss
        import aiss.memory as mem
        priv, pub = aiss.generate_keypair()
        aid = aiss.derive_agent_id(pub)
        code = """
            import sys, aiss
            from aiss import memory
            priv = bytes.fromhex(sys.argv[1]); aid = sys.argv[2]
            for i in range(int(sys.argv[3])):
                memory.store_event(aiss.stamp_event(priv, aid, {"p": sys.argv[4], "i": i}),
                                   agent_name="mp")
            """
        procs = [_run_child(code, home, priv.hex(), aid, 25, k) for k in range(4)]
        for p in procs:
            out, err = p.communicate(timeout=240)
            assert p.returncode == 0, err.decode("utf-8", "replace")
        assert len(mem.load_events(agent_name="mp", agent_id=aid, strict=True)) == 100


# ── registre des agents ────────────────────────────────────────────────────────

class TestAgentRegistry:

    def test_writers_refuse_a_truncated_registry(self, home):
        import aiss.agent_registry as reg
        from aiss import statefile
        reg.register_agent("a", "A" * 20)
        reg.register_agent("b", "B" * 20)
        f = reg.REGISTRY_FILE
        f.write_bytes(f.read_bytes()[:-10])
        before = f.read_bytes()
        with pytest.raises(statefile.StateFileUnreadable):
            reg.register_agent("c", "C" * 20)
        with pytest.raises(statefile.StateFileUnreadable):
            reg.update_last_seen("a")
        with pytest.raises(statefile.StateFileUnreadable):
            reg.unregister_agent("a")
        assert f.read_bytes() == before

    def test_register_and_unregister_roundtrip(self, home):
        import aiss.agent_registry as reg
        reg.register_agent("a", "A" * 20)
        reg.register_agent("b", "B" * 20)
        reg.unregister_agent("a")
        assert [a["name"] for a in reg.list_agents()] == ["b"]


# ── pairs A2A ──────────────────────────────────────────────────────────────────

class TestPeerRegistry:

    def test_register_peer_refuses_corrupt_file(self, home):
        import aiss.a2a as a2a
        from aiss import statefile
        a2a.register_peer({"agent_id": "peer1"})
        f = a2a._registry_path()
        f.write_bytes(f.read_bytes()[:-4])
        before = f.read_bytes()
        with pytest.raises(statefile.StateFileUnreadable):
            a2a.register_peer({"agent_id": "peer2"})
        assert f.read_bytes() == before
        assert a2a.get_peer("peer1") is None  # lecteur : tolérant


# ── anomaly_monitor / tsi_engine ───────────────────────────────────────────────

class TestMonitors:

    def test_persist_alerts_leaves_corrupt_file_untouched(self, home):
        import aiss.anomaly_monitor as am
        am._persist_alerts("m1", [{"id": 1}])
        f = am._alerts_path("m1")
        f.write_bytes(f.read_bytes()[:-3])
        before = f.read_bytes()
        am._persist_alerts("m1", [{"id": 2}])
        assert f.read_bytes() == before

    def test_persist_vrs_keeps_valid_history(self, home):
        import aiss.anomaly_monitor as am
        now = int(time.time())
        am._persist_vrs("m2", 0.1, "STABLE", now)
        am._persist_vrs("m2", 0.2, "STABLE", now + 1)
        assert len(json.loads(am._vrs_history_path("m2").read_text(encoding="utf-8"))) == 2

    def test_tsi_refuses_corrupt_baseline(self, home):
        import aiss.tsi_engine as tsi
        from aiss import statefile
        tsi.compute_tsi("agent_x", current_score=0.9)
        f = tsi._tsi_path("agent_x")
        f.write_bytes(f.read_bytes()[:-6])
        before = f.read_bytes()
        with pytest.raises(statefile.StateFileUnreadable):
            tsi.compute_tsi("agent_x", current_score=0.8)
        assert f.read_bytes() == before
        tsi.compute_tsi("agent_x", current_score=0.8, persist=False)
        assert f.read_bytes() == before

# SPDX-License-Identifier: Elastic-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Elastic License 2.0 (ELv2).
# You may not provide this software as a hosted or managed service
# to third parties without a commercial license.
# Commercial license: contact@piqrypt.com

"""
append_stamped_event : un seul chemin pour ajouter à une chaîne, sûr entre processus.
Aucun mock de aiss. Le home est redirigé : le vrai ~/.piqrypt n'est jamais touché.
"""

import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DAY = 86400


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
    monkeypatch.setattr(mem, "PIQRYPT_DIR", pd)
    monkeypatch.setattr(mem, "EVENTS_PLAIN_DIR", pd / "events" / "plain")
    monkeypatch.setattr(mem, "EVENTS_ENC_DIR", pd / "events" / "encrypted")
    monkeypatch.setattr(reg, "PIQRYPT_DIR", pd)
    monkeypatch.setattr(reg, "AGENTS_DIR", pd / "agents")
    monkeypatch.setattr(reg, "REGISTRY_FILE", pd / "registry.json")
    monkeypatch.setattr(lic, "is_pro", lambda: False)
    return h


def _agent():
    import aiss
    priv, pub = aiss.generate_keypair()
    return priv, pub, aiss.derive_agent_id(pub)


def _verify(events, pub, aid):
    import aiss
    return aiss.verify_chain(events, aiss.export_identity(aid, pub))


def _run_child(code, home, *args):
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home),
               PYTHONPATH=str(REPO_ROOT), PYTHONUTF8="1")
    return subprocess.Popen(
        [sys.executable, "-c", textwrap.dedent(code), *map(str, args)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def test_four_processes_append_without_fork(home):
    import aiss
    priv, pub, aid = _agent()
    code = """
        import sys, aiss
        priv = bytes.fromhex(sys.argv[1]); aid = sys.argv[2]
        for i in range(int(sys.argv[3])):
            aiss.append_stamped_event(priv, aid, {"p": sys.argv[4], "i": i}, agent_name="mp")
        """
    procs = [_run_child(code, home, priv.hex(), aid, 50, k) for k in range(4)]
    for p in procs:
        _, err = p.communicate(timeout=300)
        assert p.returncode == 0, err.decode("utf-8", "replace")
    events = aiss.load_events(agent_id=aid, agent_name="mp", strict=True)
    assert len(events) == 200
    assert len({e["nonce"] for e in events}) == 200
    assert _verify(events, pub, aid) is True


def test_restart_continues_the_chain(home):
    import aiss
    priv, pub, aid = _agent()
    first = [aiss.append_stamped_event(priv, aid, {"i": i}, agent_name="rs") for i in range(3)]
    code = """
        import sys, aiss
        aiss.append_stamped_event(bytes.fromhex(sys.argv[1]), sys.argv[2], {"i": 3},
                                  agent_name="rs")
        """
    p = _run_child(code, home, priv.hex(), aid)
    _, err = p.communicate(timeout=120)
    assert p.returncode == 0, err.decode("utf-8", "replace")
    events = aiss.load_events(agent_id=aid, agent_name="rs", strict=True)
    assert len(events) == 4
    assert events[3]["previous_hash"] == aiss.compute_event_hash(first[2])
    assert _verify(events, pub, aid) is True


def test_corrupt_history_makes_append_raise_and_changes_nothing(home):
    import aiss
    import aiss.memory as mem
    from aiss import statefile
    priv, pub, aid = _agent()
    for i in range(3):
        aiss.append_stamped_event(priv, aid, {"i": i}, agent_name="cr")
    f = next(mem._get_dirs("cr")[0].glob("*.json"))
    f.write_bytes(f.read_bytes()[:-10])
    before = f.read_bytes()
    with pytest.raises(statefile.StateFileUnreadable):
        aiss.append_stamped_event(priv, aid, {"i": 3}, agent_name="cr")
    assert f.read_bytes() == before


def test_month_boundary_keeps_the_chain(home):
    import aiss
    import aiss.memory as mem
    priv, pub, aid = _agent()
    now = int(time.time())
    prev = None
    for i, ts in enumerate((now - 70 * DAY, now - 65 * DAY)):
        e = aiss.stamp_event(priv, aid, {"old": i}, previous_hash=prev, timestamp=ts)
        prev = aiss.compute_event_hash(e)
        mem.store_event(e, agent_name="mb")
    for i in range(2):
        aiss.append_stamped_event(priv, aid, {"new": i}, agent_name="mb")
    files = sorted(mem._get_dirs("mb")[0].glob("*.json"))
    assert len(files) >= 2
    events = aiss.load_events(agent_id=aid, agent_name="mb", strict=True)
    assert len(events) == 4
    assert _verify(events, pub, aid) is True


def test_timestamp_never_goes_back_under_the_last_event(home):
    import aiss
    import aiss.memory as mem
    priv, pub, aid = _agent()
    future = int(time.time()) + 3600
    e = aiss.stamp_event(priv, aid, {"x": 0}, timestamp=future)
    mem.store_event(e, agent_name="ck")
    nxt = aiss.append_stamped_event(priv, aid, {"x": 1}, agent_name="ck")
    assert nxt["timestamp"] >= future
    assert nxt["previous_hash"] == aiss.compute_event_hash(e)


def test_link_key_equals_previous_hash_and_first_event_has_none(home):
    import aiss
    priv, pub, aid = _agent()
    a = aiss.append_stamped_event(priv, aid, {"n": 0}, agent_name="lk", link_key="link")
    b = aiss.append_stamped_event(priv, aid, {"n": 1}, agent_name="lk", link_key="link")
    assert "link" not in a["payload"] and a["previous_hash"] is None
    assert b["payload"]["link"] == b["previous_hash"] == aiss.compute_event_hash(a)


def test_agents_sharing_a_store_keep_separate_chains(home):
    import aiss
    p1, pub1, a1 = _agent()
    p2, pub2, a2 = _agent()
    for i in range(3):
        aiss.append_stamped_event(p1, a1, {"i": i}, agent_name="shared")
        aiss.append_stamped_event(p2, a2, {"i": i}, agent_name="shared")
    for priv, pub, aid in ((p1, pub1, a1), (p2, pub2, a2)):
        events = aiss.load_events(agent_id=aid, agent_name="shared", strict=True)
        assert len(events) == 3 and _verify(events, pub, aid) is True


def test_existing_fork_fails_verify_chain_and_history_is_not_rewritten(home):
    import aiss
    import aiss.memory as mem
    from aiss.exceptions import InvalidChainError
    priv, pub, aid = _agent()
    root = aiss.stamp_event(priv, aid, {"r": 0}, previous_hash=None)
    h = aiss.compute_event_hash(root)
    left = aiss.stamp_event(priv, aid, {"r": "left"}, previous_hash=h)
    right = aiss.stamp_event(priv, aid, {"r": "right"}, previous_hash=h)
    for e in (root, left, right):
        mem.store_event(e, agent_name="fk")
    f = next(mem._get_dirs("fk")[0].glob("*.json"))
    before = f.read_bytes()
    events = aiss.load_events(agent_id=aid, agent_name="fk", strict=True)
    with pytest.raises(InvalidChainError):
        _verify(events, pub, aid)
    aiss.append_stamped_event(priv, aid, {"r": "after"}, agent_name="fk")
    after = aiss.load_events(agent_id=aid, agent_name="fk", strict=True)
    assert len(after) == 4
    assert [e["nonce"] for e in after[:3]] == [e["nonce"] for e in events]
    assert f.read_bytes() != before  # appended, not rewritten into a different history
    with pytest.raises(InvalidChainError):
        _verify(after, pub, aid)

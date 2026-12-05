# SPDX-License-Identifier: Elastic-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Elastic License 2.0 (ELv2).
# You may not provide this software as a hosted or managed service
# to third parties without a commercial license.
# Commercial license: contact@piqrypt.com

"""
create_agent_identity ne remplace jamais une identité existante.
Le home est redirigé : le vrai ~/.piqrypt n'est jamais touché.
"""

import json
import os
import subprocess
import sys
import textwrap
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
    monkeypatch.setattr(mem, "PIQRYPT_DIR", pd)
    monkeypatch.setattr(mem, "EVENTS_PLAIN_DIR", pd / "events" / "plain")
    monkeypatch.setattr(mem, "EVENTS_ENC_DIR", pd / "events" / "encrypted")
    monkeypatch.setattr(reg, "PIQRYPT_DIR", pd)
    monkeypatch.setattr(reg, "AGENTS_DIR", pd / "agents")
    monkeypatch.setattr(reg, "REGISTRY_FILE", pd / "registry.json")
    monkeypatch.setattr(lic, "is_pro", lambda: False)
    return h


def _tree(root: Path):
    if not root.exists():
        return set()
    return {str(p.relative_to(root)) for p in root.rglob("*")
            if p.is_file() and p.suffix != ".lock"}


def _child_env(home):
    return dict(os.environ, HOME=str(home), USERPROFILE=str(home),
                PYTHONPATH=str(REPO_ROOT), PYTHONUTF8="1")


def test_second_creation_raises_and_leaves_files_unchanged(home):
    import aiss.agent_registry as reg
    from aiss.identity import create_agent_identity
    create_agent_identity("dup")
    d = reg.AGENTS_DIR / "dup"
    key_before = (d / "private.key.json").read_bytes()
    ident_before = (d / "identity.json").read_bytes()
    with pytest.raises(FileExistsError) as exc:
        create_agent_identity("dup")
    assert "dup" in str(exc.value)
    assert (d / "private.key.json").read_bytes() == key_before
    assert (d / "identity.json").read_bytes() == ident_before


def test_second_creation_with_passphrase_keeps_encrypted_key(home):
    import aiss.agent_registry as reg
    from aiss.identity import create_agent_identity
    create_agent_identity("enc", passphrase="correct horse battery")
    d = reg.AGENTS_DIR / "enc"
    before = (d / "private.key.enc").read_bytes()
    with pytest.raises(FileExistsError):
        create_agent_identity("enc", passphrase="another passphrase")
    assert (d / "private.key.enc").read_bytes() == before


def test_base_dir_mode_refuses_overwrite(tmp_path, home):
    from aiss.identity import create_agent_identity
    base = tmp_path / "base"
    create_agent_identity("bd", base_dir=base)
    key = base / "agents" / "bd" / "private.key.json"
    before = key.read_bytes()
    with pytest.raises(FileExistsError):
        create_agent_identity("bd", base_dir=base)
    assert key.read_bytes() == before


def test_damaged_registry_creates_nothing_then_repair_succeeds(home):
    import aiss.agent_registry as reg
    from aiss import statefile
    from aiss.identity import create_agent_identity
    reg.PIQRYPT_DIR.mkdir(parents=True, exist_ok=True)
    reg.REGISTRY_FILE.write_text("{ not json")
    before = _tree(reg.PIQRYPT_DIR)
    with pytest.raises(statefile.StateFileError):
        create_agent_identity("dmg")
    assert _tree(reg.PIQRYPT_DIR) == before
    assert not (reg.AGENTS_DIR / "dmg").exists()
    reg.REGISTRY_FILE.write_text("{}")
    result = create_agent_identity("dmg")
    assert result is not None
    assert (reg.AGENTS_DIR / "dmg" / "identity.json").exists()


def test_register_failure_leaves_nothing_and_retry_succeeds(home, monkeypatch):
    import aiss.agent_registry as reg
    from aiss.identity import create_agent_identity
    real = reg.register_agent

    def boom(*a, **k):
        raise RuntimeError("registry write failed")

    monkeypatch.setattr(reg, "register_agent", boom)
    with pytest.raises(RuntimeError):
        create_agent_identity("rf")
    assert not (reg.AGENTS_DIR / "rf").exists()
    assert _tree(reg.PIQRYPT_DIR) == set()
    monkeypatch.setattr(reg, "register_agent", real)
    create_agent_identity("rf")
    assert (reg.AGENTS_DIR / "rf" / "private.key.json").exists()


def test_two_processes_same_name_exactly_one_wins(home):
    code = """
        import sys
        from aiss.identity import create_agent_identity
        try:
            create_agent_identity("race")
            print("OK")
        except FileExistsError:
            print("EXISTS")
        """
    procs = [subprocess.Popen([sys.executable, "-c", textwrap.dedent(code)],
                              env=_child_env(home), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) for _ in range(2)]
    outs = []
    for p in procs:
        out, err = p.communicate(timeout=180)
        assert p.returncode == 0, err.decode("utf-8", "replace")
        outs.append(out.decode().strip().splitlines()[-1].strip())
    assert sorted(outs) == ["EXISTS", "OK"]
    pd = home / ".piqrypt"
    reg = json.loads((pd / "registry.json").read_text())
    ident = json.loads((pd / "agents" / "race" / "identity.json").read_text())
    entry = reg["race"] if "race" in reg else reg.get("agents", {}).get("race")
    assert entry["agent_id"] == ident["agent_id"]


def test_cli_second_creation_exits_nonzero_key_unchanged(home):
    import aiss.agent_registry as reg
    from aiss.identity import create_agent_identity
    create_agent_identity("cli1")
    key = reg.AGENTS_DIR / "cli1" / "private.key.json"
    before = key.read_bytes()
    code = """
        import sys
        from cli.main import main
        sys.argv = ["piqrypt", "identity", "create", "--name", "cli1", "--non-interactive"]
        main()
        """
    p = subprocess.run([sys.executable, "-c", textwrap.dedent(code)],
                       env=_child_env(home), capture_output=True, timeout=180,
                       cwd=str(REPO_ROOT))
    assert p.returncode != 0, p.stdout.decode("utf-8", "replace")
    assert key.read_bytes() == before


def test_vigil_create_existing_returns_409(home):
    import aiss.agent_registry as reg
    from aiss.identity import create_agent_identity
    create_agent_identity("vg")
    key = reg.AGENTS_DIR / "vg" / "private.key.json"
    before = key.read_bytes()
    from vigil import vigil_server
    handler = vigil_server.VIGILHandler.__new__(vigil_server.VIGILHandler)
    sent = {}
    handler._send_error = lambda code, msg: sent.update(code=code, msg=msg)
    handler._api_create_agent({"name": "vg"})
    assert sent.get("code") == 409
    assert key.read_bytes() == before

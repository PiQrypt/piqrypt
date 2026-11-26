# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 PiQrypt Inc.
"""
Tests for cmd_audit isinstance guard and cmd_stamp PIQRYPT_PASSPHRASE fallback.
"""

import json
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
import aiss

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_identity():
    priv, pub = aiss.generate_keypair()
    agent_id = aiss.derive_agent_id(pub)
    identity = aiss.export_identity(agent_id, pub)
    return priv, pub, agent_id, identity


# ---------------------------------------------------------------------------
# cmd_audit — isinstance guard
# ---------------------------------------------------------------------------

class TestCmdAuditGuard:
    def test_bare_list_prints_error_and_exits(self, tmp_path):
        """A bare list in the chain file must produce a clear error, not AttributeError."""
        from cli.main import cmd_audit

        chain_file = tmp_path / "events.json"
        chain_file.write_text(json.dumps([{"version": "AISS-1.0"}]))

        args = SimpleNamespace(chain_file=str(chain_file))
        with pytest.raises(SystemExit) as exc_info:
            cmd_audit(args)
        assert exc_info.value.code == 1

    def test_bare_list_message_mentions_export(self, tmp_path, capsys):
        """The error message must mention 'piqrypt export'."""
        from cli.main import cmd_audit

        chain_file = tmp_path / "events.json"
        chain_file.write_text(json.dumps([]))

        args = SimpleNamespace(chain_file=str(chain_file))
        with pytest.raises(SystemExit):
            cmd_audit(args)
        captured = capsys.readouterr()
        assert "piqrypt export" in captured.err

    def test_valid_audit_format_passes(self, tmp_path):
        """A valid AISS-1.0-AUDIT file must not raise."""
        from cli.main import cmd_audit

        priv, pub, agent_id, identity = _make_identity()
        event = aiss.stamp_event(priv, agent_id, {"action": "test"})

        audit_data = aiss.export_audit_chain(identity, [event])
        chain_file = tmp_path / "audit.json"
        chain_file.write_text(json.dumps(audit_data))

        args = SimpleNamespace(chain_file=str(chain_file))
        result = cmd_audit(args)
        assert result == 0


# ---------------------------------------------------------------------------
# cmd_stamp — PIQRYPT_PASSPHRASE fallback
# ---------------------------------------------------------------------------

class TestCmdStampPassphrase:
    def _write_identity_with_key_path(self, tmp_path, encrypted=True):
        """Write an identity.json that points to a key (encrypted or plain)."""
        priv, pub, agent_id, identity = _make_identity()

        if encrypted:
            from aiss.key_store import save_encrypted_key
            key_path = tmp_path / "private.key.enc"
            save_encrypted_key(priv, "test-passphrase-123", key_path)
        else:
            from aiss.key_store import save_plaintext_key
            key_path = tmp_path / "private.key.json"
            save_plaintext_key(priv, key_path)

        identity_file = tmp_path / "identity.json"
        identity_file.write_text(json.dumps({
            "identity": identity,
            "agent_id": agent_id,
            "key_path": str(key_path),
        }))
        return identity_file, key_path, agent_id, priv, identity

    def test_non_interactive_reads_env_var(self, tmp_path, monkeypatch):
        """With --non-interactive and PIQRYPT_PASSPHRASE set, no getpass prompt."""
        from cli.main import cmd_stamp

        identity_file, key_path, agent_id, priv, identity = \
            self._write_identity_with_key_path(tmp_path, encrypted=True)

        monkeypatch.setenv("PIQRYPT_PASSPHRASE", "test-passphrase-123")
        monkeypatch.setenv("PIQRYPT_TELEMETRY", "0")
        output_file = tmp_path / "event.json"

        args = SimpleNamespace(
            identity_file=str(identity_file),
            payload='{"action": "test"}',
            previous_hash=None,
            output=str(output_file),
            non_interactive=True,
        )

        # stdin is not a tty in test — patch isatty to simulate non-interactive
        with patch("sys.stdin") as mock_stdin:
            mock_stdin.isatty.return_value = False
            cmd_stamp(args)

        assert output_file.exists()
        event = json.loads(output_file.read_text())
        assert event["agent_id"] == agent_id

    def test_non_interactive_no_env_exits(self, tmp_path, monkeypatch):
        """With --non-interactive and no PIQRYPT_PASSPHRASE, exit code 1."""
        from cli.main import cmd_stamp

        identity_file, key_path, agent_id, priv, identity = \
            self._write_identity_with_key_path(tmp_path, encrypted=True)

        monkeypatch.delenv("PIQRYPT_PASSPHRASE", raising=False)

        args = SimpleNamespace(
            identity_file=str(identity_file),
            payload='{"action": "test"}',
            previous_hash=None,
            output=None,
            non_interactive=True,
        )

        with patch("sys.stdin") as mock_stdin:
            mock_stdin.isatty.return_value = False
            with pytest.raises(SystemExit) as exc_info:
                cmd_stamp(args)
        assert exc_info.value.code == 1

    def test_no_tty_reads_env_var(self, tmp_path, monkeypatch):
        """Without a TTY and with PIQRYPT_PASSPHRASE set, no getpass prompt."""
        from cli.main import cmd_stamp

        identity_file, key_path, agent_id, priv, identity = \
            self._write_identity_with_key_path(tmp_path, encrypted=True)

        monkeypatch.setenv("PIQRYPT_PASSPHRASE", "test-passphrase-123")
        monkeypatch.setenv("PIQRYPT_TELEMETRY", "0")
        output_file = tmp_path / "event.json"

        args = SimpleNamespace(
            identity_file=str(identity_file),
            payload='{"action": "test"}',
            previous_hash=None,
            output=str(output_file),
            non_interactive=False,
        )

        with patch("sys.stdin") as mock_stdin:
            mock_stdin.isatty.return_value = False
            cmd_stamp(args)

        assert output_file.exists()

    def test_unencrypted_key_needs_no_passphrase(self, tmp_path, monkeypatch):
        """An unencrypted key path works without any passphrase."""
        from cli.main import cmd_stamp

        identity_file, key_path, agent_id, priv, identity = \
            self._write_identity_with_key_path(tmp_path, encrypted=False)

        monkeypatch.delenv("PIQRYPT_PASSPHRASE", raising=False)
        monkeypatch.setenv("PIQRYPT_TELEMETRY", "0")
        output_file = tmp_path / "event.json"

        args = SimpleNamespace(
            identity_file=str(identity_file),
            payload='{"action": "test"}',
            previous_hash=None,
            output=str(output_file),
            non_interactive=False,
        )

        with patch("sys.stdin") as mock_stdin:
            mock_stdin.isatty.return_value = False
            cmd_stamp(args)

        assert output_file.exists()


# ---------------------------------------------------------------------------
# trial --ref validation
# ---------------------------------------------------------------------------

class TestTrialRef:
    def test_valid_ref_accepted(self):
        from aiss.trial import _validate_ref
        assert _validate_ref("moltbook") == "moltbook"
        assert _validate_ref("my-source_01") == "my-source_01"
        assert _validate_ref(None) is None

    def test_invalid_ref_raises(self):
        from aiss.trial import _validate_ref, TrialError
        with pytest.raises(TrialError):
            _validate_ref("UPPERCASE")
        with pytest.raises(TrialError):
            _validate_ref("has space")
        with pytest.raises(TrialError):
            _validate_ref("a" * 33)  # too long
        with pytest.raises(TrialError):
            _validate_ref("")  # empty

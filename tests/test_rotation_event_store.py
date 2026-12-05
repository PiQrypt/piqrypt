# SPDX-License-Identifier: Elastic-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Elastic License 2.0 (ELv2).
# You may not provide this software as a hosted or managed service
# to third parties without a commercial license.
# Commercial license: contact@piqrypt.com

"""
create_rotation_pcp_event : un échec de stockage n'est plus avalé en silence.
Le home est redirigé : le vrai ~/.piqrypt n'est jamais touché.
"""

import logging

import pytest


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    return h


def _rotate():
    import aiss
    from aiss.identity import create_rotation_pcp_event
    old_priv, old_pub = aiss.generate_keypair()
    _, new_pub = aiss.generate_keypair()
    return create_rotation_pcp_event(old_priv, old_pub, new_pub, previous_hash="ab" * 32)


def test_state_file_error_is_re_raised(home, monkeypatch):
    import aiss.memory as mem
    from aiss import statefile

    def boom(*a, **k):
        raise statefile.StateFileUnreadable("damaged month file")

    monkeypatch.setattr(mem, "store_event", boom)
    with pytest.raises(statefile.StateFileError):
        _rotate()


def test_other_error_is_logged_and_event_still_returned(home, monkeypatch, caplog):
    import aiss.identity as ident
    import aiss.memory as mem

    def boom(*a, **k):
        raise RuntimeError("memory not initialised")

    monkeypatch.setattr(mem, "store_event", boom)
    ident.logger.addHandler(caplog.handler)
    try:
        event = _rotate()
    finally:
        ident.logger.removeHandler(caplog.handler)
    assert event["signature"] and event["payload"]
    assert any(r.levelno == logging.WARNING and "NOT stored" in r.getMessage()
               for r in caplog.records)

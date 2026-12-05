# SPDX-License-Identifier: Elastic-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Elastic License 2.0 (ELv2).
# You may not provide this software as a hosted or managed service
# to third parties without a commercial license.
# Commercial license: contact@piqrypt.com

"""
compute_vrs passe ses arguments au bon emplacement de compute_tsi.
Le home est redirigé : le vrai ~/.piqrypt n'est jamais touché.
"""

import json
import logging

import pytest


@pytest.fixture
def tsi_home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    import aiss.tsi_engine as tsi
    monkeypatch.setattr(tsi, "TSI_DIR", h / ".piqrypt" / "tsi")
    return h


def test_snapshot_carries_requested_current_time(tsi_home):
    import aiss.tsi_engine as tsi
    from aiss.anomaly_monitor import compute_vrs
    when = 1_700_000_000
    result = compute_vrs("vrs1", agent_id="vrs1-id", events=[], current_time=when,
                         persist=False)
    data = json.loads(tsi._tsi_path("vrs1-id").read_text())
    assert [s["timestamp"] for s in data["snapshots"]] == [when]
    assert "unavailable" not in result["components"]["tsi"]["details"]


def test_damaged_baseline_is_left_alone_warns_and_is_flagged(tsi_home, caplog):
    import aiss.tsi_engine as tsi
    from aiss.anomaly_monitor import compute_vrs
    path = tsi._tsi_path("vrs2-id")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{ damaged")
    before = path.read_bytes()
    import aiss.anomaly_monitor as am
    am.logger.addHandler(caplog.handler)
    try:
        result = compute_vrs("vrs2", agent_id="vrs2-id", events=[], current_time=1_700_000_000,
                             persist=False)
    finally:
        am.logger.removeHandler(caplog.handler)
    assert path.read_bytes() == before
    assert any("vrs2" in r.getMessage() and r.levelno == logging.WARNING
               for r in caplog.records)
    details = result["components"]["tsi"]["details"]
    assert details["unavailable"] is True
    assert details["reason"]

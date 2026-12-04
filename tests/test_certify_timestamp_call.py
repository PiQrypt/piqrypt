# SPDX-License-Identifier: Elastic-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Elastic License 2.0 (ELv2).
# You may not provide this software as a hosted or managed service
# to third parties without a commercial license.
# Commercial license: contact@piqrypt.com

"""certify_timestamp doit appeler rfc3161.request_timestamp et garder son repli réseau."""

import base64
import json
import zipfile

import pytest

import aiss
import aiss.rfc3161 as rfc
from aiss.certification import certify_timestamp, compute_audit_hash


@pytest.fixture
def audit_file(tmp_path):
    priv, pub = aiss.generate_keypair()
    aid = aiss.derive_agent_id(pub)
    genesis = aiss.stamp_genesis_event(priv, pub, aid, {"a": 1})
    audit = {"agent_id": aid, "events": [genesis]}
    path = tmp_path / "audit.json"
    path.write_text(json.dumps(audit), encoding="utf-8")
    return priv, str(path), audit


def test_timestamp_token_is_requested_and_bundled(audit_file, tmp_path, monkeypatch):
    priv, path, audit = audit_file
    seen = []

    def fake(data, tsa_url=None, timeout=10, **kw):
        seen.append((data, tsa_url))
        return {"status": "granted", "url": tsa_url,
                "token": "base64:" + base64.b64encode(b"TOKEN-BYTES").decode()}

    monkeypatch.setattr(rfc, "request_timestamp", fake)
    out = certify_timestamp(path, priv, "CA", output_dir=str(tmp_path), tsa_url="http://tsa.test/tsr")

    assert seen == [(compute_audit_hash(audit).encode(), "http://tsa.test/tsr")]
    assert out["certificate"]["tsa"] == {"url": "http://tsa.test/tsr", "token_size": 11}
    with zipfile.ZipFile(out["bundle_path"]) as zf:
        assert zf.read("tsa_token.tsr") == b"TOKEN-BYTES"


def test_network_failure_still_falls_back_without_timestamp(audit_file, tmp_path, monkeypatch):
    priv, path, _ = audit_file

    def down(*a, **kw):
        raise rfc.TSAUnavailableError("unreachable")

    monkeypatch.setattr(rfc, "request_timestamp", down)
    out = certify_timestamp(path, priv, "CA", output_dir=str(tmp_path))
    assert "tsa" not in out["certificate"]
    with zipfile.ZipFile(out["bundle_path"]) as zf:
        assert "tsa_token.tsr" not in zf.namelist()

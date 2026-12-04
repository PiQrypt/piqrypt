# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Part of the AISS protocol specification.
# Free to use, modify, and redistribute -- see root LICENSE for details.

"""BridgeProtocol avertit une fois, à l'init, que le blocage par les bridges n'est pas effectif."""

import logging

from aiss.bridge_protocol import BridgeAction, BridgeProtocol

LOGGER = "aiss.bridge_protocol"


def _warnings(caplog):
    return [r for r in caplog.records
            if r.name == LOGGER and r.levelno == logging.WARNING
            and "not effective" in r.getMessage()]


def test_warning_once_when_policy_file_exists(tmp_path, caplog):
    policy = tmp_path / "policy.yaml"
    policy.write_text("name: x\n", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        bp = BridgeProtocol(agent_name="a", policy_path=policy)
        bp.on_action_gate(BridgeAction(name="web_search"))
        bp.on_action_gate(BridgeAction(name="web_search"))
    assert len(_warnings(caplog)) == 1


def test_no_warning_without_policy_file(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        BridgeProtocol(agent_name="a", policy_path=tmp_path / "absent.yaml")
    assert _warnings(caplog) == []


def test_gate_behaviour_is_unchanged(tmp_path):
    policy = tmp_path / "policy.yaml"
    policy.write_text("name: x\n", encoding="utf-8")
    bp = BridgeProtocol(agent_name="a", policy_path=policy)
    assert bp.on_action_gate(BridgeAction(name="web_search")) is True

# SPDX-License-Identifier: Elastic-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Elastic License 2.0 (ELv2).
# You may not provide this software as a hosted or managed service
# to third parties without a commercial license.
# Commercial license: contact@piqrypt.com

"""Les événements co-signés d'un handshake A2A doivent passer verify_chain (deux rôles)."""

import aiss
from aiss import a2a


def _handshake():
    pa, pua = aiss.generate_keypair()
    ia = aiss.derive_agent_id(pua)
    pb, pub = aiss.generate_keypair()
    ib = aiss.derive_agent_id(pub)
    proposal = a2a.create_identity_proposal(pa, pua, ia)
    response = a2a.create_identity_response(pb, pub, ib, proposal)
    return (pa, pua, ia), (pb, pub, ib), proposal, response


def _chain_with_cosigned(agent, proposal, response):
    priv, pub, aid = agent
    first = aiss.stamp_event(priv, aid, {"event_type": "before"}, previous_hash=None)
    cosigned = a2a.build_cosigned_handshake_event(
        priv, aid, proposal, response, previous_hash=aiss.compute_event_hash(first))
    return [first, cosigned], aiss.export_identity(aid, pub)


def test_initiator_cosigned_event_verifies_in_a_chain():
    a, b, proposal, response = _handshake()
    events, identity = _chain_with_cosigned(a, proposal, response)
    assert events[1]["payload"]["my_role"] == "initiator"
    assert aiss.verify_chain(events, identity) is True


def test_responder_cosigned_event_verifies_in_a_chain():
    a, b, proposal, response = _handshake()
    events, identity = _chain_with_cosigned(b, proposal, response)
    assert events[1]["payload"]["my_role"] == "responder"
    assert aiss.verify_chain(events, identity) is True


def test_cosigned_event_alone_verifies():
    a, b, proposal, response = _handshake()
    priv, pub, aid = a
    event = a2a.build_cosigned_handshake_event(priv, aid, proposal, response)
    assert aiss.verify_chain([event], aiss.export_identity(aid, pub)) is True


def test_handshake_messages_keep_their_base58_signatures():
    a, b, proposal, response = _handshake()
    assert a2a.verify_identity_proposal(proposal) is True
    assert a2a.verify_identity_response(response, proposal) is True

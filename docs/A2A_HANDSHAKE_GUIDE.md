# Agent-to-Agent Handshake Protocol

**Version:** 1.5.0  
**Date:** 2026-02-21  
**Status:** Current

---

This guide describes the A2A API that exists in `aiss/a2a.py`. It records a handshake between two
agents as an event signed by both, in each agent's chain. A2A does not discover peers over a
network and has no server: the two agents exchange the proposal and the response themselves
(file, HTTP, queue).

---

## 🤝 What A2A does

- **Proposal**: agent A signs a proposal that carries its public key and capabilities.
- **Response**: agent B verifies the proposal, signs a response, and builds a co-signed handshake event.
- **Co-signed event**: both agents build the same event, signed by both, and store it in their own chain.
- **Local peer registry**: the peer that was verified is remembered in `~/.piqrypt/peers.json`.

---

## 🚀 Quick Start

```python
import aiss
from aiss.a2a import (
    build_cosigned_handshake_event,
    create_identity_proposal,
    get_peer,
    list_peers,
    perform_handshake,
    verify_identity_response,
)

priv_a, pub_a = aiss.generate_keypair()
agent_a = aiss.derive_agent_id(pub_a)
priv_b, pub_b = aiss.generate_keypair()
agent_b = aiss.derive_agent_id(pub_b)

# 1. Agent A proposes
proposal = create_identity_proposal(
    priv_a, pub_a, agent_a,
    capabilities=["stamp", "verify"],
    metadata={"role": "orchestrator"},
)

# 2. Agent B verifies the proposal, answers, and stores the co-signed event
result = perform_handshake(priv_b, pub_b, agent_b, proposal, my_capabilities=["stamp", "verify"])
response = result["response"]  # also: result["cosigned_event"], result["session_id"]

# 3. Agent A checks the response and builds the same co-signed event for its own chain
assert verify_identity_response(response, proposal)
event_a = build_cosigned_handshake_event(priv_a, agent_a, proposal, response)
aiss.store_event(event_a, agent_name="agent_a")

# 4. The peer is known locally
print(get_peer(agent_a) is not None, len(list_peers()))   # True 1
```

`perform_handshake` also registers the peer and stores the event (`store_in_memory=True` by default).

---

## 🔒 What is signed

1. **Proposal**: signed by agent A (`verify_identity_proposal`).
2. **Response**: signed by agent B, bound to the proposal (`verify_identity_response`).
3. **Handshake event** (`a2a_handshake`): signed by both agents over the same payload. Changing
   `capabilities_agreed` after signing invalidates both signatures.

Neither agent can later deny taking part. Each event carries a nonce, so a recorded handshake
event cannot be replayed as a new one.

---

## 🧩 Interaction with a peer that does not use PiQrypt

`record_external_interaction(private_key, agent_id, peer_identifier, interaction_data, ...)` records
an interaction with a peer that cannot sign. Only your side is signed.

---

## 🚫 Not available in this release

Handshake rejection with a reason, handshake expiry, a shared or distributed peer registry, peer
discovery by capability, and witnesses are not implemented. The peer registry is the local file
used by `register_peer`, `get_peer` and `list_peers`.

---

## 📚 API Reference

All functions are in `aiss.a2a`.

| Function | Role |
|---|---|
| `create_identity_proposal(private_key, public_key, agent_id, capabilities=None, metadata=None)` | Agent A: signed proposal |
| `verify_identity_proposal(proposal)` | Check a proposal |
| `create_identity_response(private_key, public_key, agent_id, proposal, capabilities=None, accepted=True)` | Agent B: signed response |
| `verify_identity_response(response, original_proposal)` | Check a response against its proposal |
| `create_session_confirmation(private_key, agent_id, response)` | Agent A: confirm the session |
| `build_cosigned_handshake_event(my_private_key, my_agent_id, proposal, response, previous_hash=None)` | Build the co-signed event |
| `perform_handshake(my_private_key, my_public_key, my_agent_id, peer_proposal, my_capabilities=None, previous_hash=None, store_in_memory=True)` | Agent B: whole flow in one call |
| `register_peer(peer_identity)`, `get_peer(agent_id)`, `list_peers()` | Local peer registry |
| `record_external_interaction(private_key, agent_id, peer_identifier, interaction_data, previous_hash=None, store_in_memory=True)` | Interaction with a peer that does not use PiQrypt |
| `create_a2a_message(private_key, agent_id, peer_agent_id, message_type, data, session_id=None, previous_hash=None, store_in_memory=True)` | Signed message to a peer |

---

---

**Intellectual Property Notice**

Core protocol concepts described in this document were deposited
via e-Soleau with the French National Institute of Industrial Property (INPI):

Primary deposit:  DSO2026006483 — 19 February 2026
Addendum:         DSO2026009143 — 12 March 2026

These deposits establish proof of authorship and prior art
for the PCP protocol specification and PiQrypt reference implementation.

PCP (Proof of Continuity Protocol) is an open protocol specification.
It may be implemented independently by any compliant system.
PiQrypt is the reference implementation.

© 2026 PiQrypt — contact@piqrypt.com

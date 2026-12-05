<div align="center">

# PiQrypt

### Every action your AI agent takes — signed, chained, provable.

[![PyPI](https://img.shields.io/pypi/v/piqrypt?color=00c8e0&label=PyPI&style=flat-square)](https://pypi.org/project/piqrypt/)
[![Downloads](https://img.shields.io/pepy/dt/piqrypt?style=flat-square&color=00e09a)](https://pypi.org/project/piqrypt/)
[![CI](https://img.shields.io/github/actions/workflow/status/piqrypt/piqrypt/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/piqrypt/piqrypt/actions)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square)](https://pypi.org/project/piqrypt/)
[![License](https://img.shields.io/badge/AISS%20core-MIT-green?style=flat-square)](LICENSE)
[![Post-Quantum](https://img.shields.io/badge/Post--Quantum-ML--DSA--65-ff8c00?style=flat-square)](https://csrc.nist.gov/pubs/fips/204/final)
[![e-Soleau](https://img.shields.io/badge/e--Soleau-DSO2026006483-7c3aed?style=flat-square)](https://www.inpi.fr)
[![AISS](https://img.shields.io/badge/AISS-v2.0-green)](https://aiss-standard.org)

**1,000+ tests · MCP, LangChain and Hermes bridges checked at each release · 4-layer stack**

[Website](https://piqrypt.com) · [Quick Start](QUICK-START.md) · [PyPI](https://pypi.org/project/piqrypt/) · [Protocol](docs/RFC_AISS_v2.0.md)

---

</div>

![Vigil Dashboard](docs/screenshots/vigil-dashboard.png)
---

```
WITHOUT PiQrypt                          WITH PiQrypt
──────────────────────────────           ──────────────────────────────────────────
agent.execute(action)                    event = aiss.stamp_event(priv, agent_id, {
                                             "action": "portfolio_rebalance",
What happened?                               "confidence": 0.94
  UNKNOWN                                })
                                         aiss.store_event(event)
Who authorized it?
  UNKNOWN                                # Who acted?      ✅ agent_id: PIQR1a3f8...
                                         # What happened?  ✅ signed · hash-chained
Can we prove it?                         # Authorized?     ✅ TrustGate: ALLOW
  NO                                     # Provable?       ✅ .pqz · offline
```

---

## What is PiQrypt?

PiQrypt is the **cryptographic identity, memory and governance layer** for autonomous AI agents.

It answers three questions regulators and auditors are asking today: *who acted, what happened, should it have?* — with signed, hash-chained records, offline-verifiable, cross-framework, portable in a self-contained `.pqz` archive readable without PiQrypt installed.

> Just as OAuth solved delegated authorization without sharing credentials —
> **PCP (Proof of Continuity Protocol)** does the same for AI agent accountability.
> The infrastructure primitive that was missing.

---

## Why now

Autonomous agents execute financial transactions, generate legally relevant content, and coordinate without human review — in production, today. Three regulatory frameworks are converging simultaneously:

| Framework | What it asks for |
|---|---|
| **EU AI Act** — Art. 12/14 | Automatic event logging · human oversight |
| **ANSSI 2024** — R25/R29 | Input and output filtering · logging of all processing |
| **NIST AI RMF** — GOVERN 3.2 | Roles and oversight for human-AI configurations |

These references say what each text asks for. PiQrypt supports event logging and human decisions; it does not make a system compliant. See [docs/LIMITS_AND_POSTURE.md](docs/LIMITS_AND_POSTURE.md).

Traditional logs are forgeable. Traditional monitoring is session-scoped. PiQrypt signs and hash-chains each event, so that a later change to a stamped event is detectable.

---

## Quick Start

```bash
pip install piqrypt
```

Launch the full stack:

```bash
piqrypt start                              # interactive tier selection
piqrypt start --tier free                  # Vigil dashboard · port 8421
piqrypt start --tier business --manual     # + TrustGate human approval queue
```

Try Pro free for 30 days: `piqrypt trial start` (no email, no card).
See [docs/LICENSE-SYSTEM.md#30-day-pro-trial](docs/LICENSE-SYSTEM.md#30-day-pro-trial) for what is included.

Python API — two lines to get started:

```python
import piqrypt as aiss

private_key, public_key = aiss.generate_keypair()
agent_id = aiss.derive_agent_id(public_key)

event = aiss.stamp_event(
    private_key, agent_id,
    {"action": "recommendation", "asset": "AAPL", "confidence": 0.94}
)
aiss.store_event(event)

identity = aiss.export_identity(agent_id, public_key)
aiss.verify_chain([event], identity)  # ✅ Chain verified — 1 event, 0 anomalies
```

LangChain — one parameter, agent unchanged:

```python
from bridges.langchain import PiQryptCallbackHandler
# agent created with: piqrypt identity create --name my_agent
handler = PiQryptCallbackHandler(identity_file="my_agent")
your_chain.invoke(inputs, config={"callbacks": [handler]})
# CrewAI:  from bridges.crewai import AuditedAgent as Agent
# AutoGen: from bridges.autogen import AuditedAssistant
# MCP:     from bridges.mcp import AuditedMCPClient
```

CLI:

```bash
# Create identity (private key stored encrypted in ~/.piqrypt/agents/)
piqrypt identity create --name my_agent --output identity.json

# Sign an event (interactive passphrase prompt, or set PIQRYPT_PASSPHRASE + --non-interactive)
piqrypt stamp identity.json --payload '{"action":"trade","symbol":"AAPL"}' --output event.json

# Verify
piqrypt verify event.json --identity identity.json
# ✅ Signature valid
```
![TrustGate Console](docs/screenshots/trustgate-console.png)
---

## Architecture — 4 layers

```
Your agents (LangChain · CrewAI · AutoGen · MCP · Ollama · ROS2 · RPi · …)
│
│  2 lines of code
│
┌───────────────────────────▼─────────────────────────────────────────┐
│  TrustGate — Policy engine                             port 8422     │
│  ALLOW · REQUIRE_HUMAN · BLOCK · QUARANTINE                          │
├─────────────────────────────────────────────────────────────────────┤
│  Vigil — Real-time behavioral monitoring               port 8421     │
│  VRS risk score · A2C anomaly detection · TSI                        │
├─────────────────────────────────────────────────────────────────────┤
│  PiQrypt Core — Continuity engine                                    │
│  .pqz portable archives · RFC 3161 TSA · ML-DSA-65                  │
├─────────────────────────────────────────────────────────────────────┤
│  AISS — Agent Identity Signing Standard                MIT ©2026     │
│  Ed25519 identity · SHA-256 hash chains · PCP                        │
└─────────────────────────────────────────────────────────────────────┘
```

| Layer | License | What it does |
|---|---|---|
| **AISS** | MIT | Identity, signing, chain verification, A2A handshake · [aiss-standard.org](https://aiss-standard.org) |
| **PiQrypt Core** | ELv2 | VRS scoring, `.pqz` certified archives, RFC 3161 |
| **Vigil** | ELv2 | Real-time behavioral dashboard — port 8421 |
| **TrustGate** | ELv2 | Deterministic policy engine — port 8422 |

---

## AISS — Open Standard

AISS (Agent Identity and Signature Standard) is an open, MIT-licensed
protocol, usable without PiQrypt.

```bash
pip install aiss-standard   # MIT · no quotas · no accounts
```

→ Spec: [aiss-standard.org](https://aiss-standard.org)  
→ GitHub: [github.com/PiQrypt/aiss-standard](https://github.com/PiQrypt/aiss-standard)

**PiQrypt** is the reference implementation — adds Vigil, TrustGate,
bridges, certified exports, and Doorkeeper on top of AISS.

---

## Framework Bridges

**Bridges record what your agent does in a signed, hash-chained history.**

| Bridge | Install | Integration | Status |
|---|---|---|---|
| LangChain | `pip install piqrypt[langchain]` | `PiQryptCallbackHandler` | Checked at each release (since 1.11.3) |
| MCP | `pip install piqrypt[mcp]` | `AuditedMCPClient` (you provide the transport) | Checked at each release (since 1.11.3) |
| Hermes | `pip install piqrypt`, then `hermes plugins enable piqrypt-audit` | Hermes plugin | Checked at each release (since 1.11.3) |
| CrewAI | `pip install piqrypt[crewai]` | `AuditedAgent`, `AuditedCrew` | Under revision, not covered by release checks |
| Ollama | `pip install piqrypt[ollama]` | `AuditedOllama` | Under revision, not covered by release checks |
| OpenClaw | `pip install piqrypt[openclaw]` | `AuditableOpenClaw` | Under revision, not covered by release checks |
| Session | `pip install piqrypt[session]` | N-agent co-signed sessions | Under revision, not covered by release checks |
| AutoGen | `pip install piqrypt[autogen]` | `AuditedAssistant`, `AuditedUserProxy` | Experimental |
| ROS2 | `pip install piqrypt[ros]` | `AuditedNode` | Experimental |
| Raspberry Pi | `pip install piqrypt[rpi]` | `AuditedPiAgent` | Experimental |

The TrustGate hook in the bridges is present but does not block actions in this release: bridges record, they do not enforce policy.

```bash
pip install piqrypt[all-bridges]   # install all at once
```

**Privacy by design:** raw prompts, model responses, and tool outputs are never stored — only their SHA-256 fingerprints. Structural, not configurable.

**Offline by default:** no third-party server receives any data. A `.pqz` archive can be verified offline, without access to the original infrastructure.

---

## Cross-framework trust — AgentSession

When agents from different frameworks collaborate, `AgentSession` records the full interaction as co-signed chain entries, each verifiable by every party — without a shared server.

```python
from bridges.session import AgentSession
import piqrypt as aiss

planner_key,  planner_pub  = aiss.generate_keypair()
executor_key, executor_pub = aiss.generate_keypair()
reviewer_key, reviewer_pub = aiss.generate_keypair()

session = AgentSession(agents=[
    {"name": "planner",  "agent_id": aiss.derive_agent_id(planner_pub),
     "private_key": planner_key,  "public_key": planner_pub},
    {"name": "executor", "agent_id": aiss.derive_agent_id(executor_pub),
     "private_key": executor_key, "public_key": executor_pub},
    {"name": "reviewer", "agent_id": aiss.derive_agent_id(reviewer_pub),
     "private_key": reviewer_key, "public_key": reviewer_pub},
])
session.start()
# → 3 co-signed handshakes recorded (N*(N-1)/2 pairs), one in each agent's chain

session.stamp("planner",  "task_delegation", {"task": "analyze_portfolio"}, peer="executor")
session.stamp("executor", "task_completed",  {"result_hash": "…"},          peer="reviewer")
session.stamp("reviewer", "review_signed",   {"approved": True},            peer="planner")
```

**[→ A2A Session Guide](docs/A2A_SESSION_GUIDE.md)**

---

## Project Status

| Component | Status | Notes |
|---|---|---|
| AISS standard | ✅ Stable | `pip install aiss-standard` · [aiss-standard.org](https://aiss-standard.org) · MIT |
| AISS core (PiQrypt impl.) | ✅ Stable | bundled in `pip install piqrypt` |
| Framework bridges | See the status column in [Framework Bridges](#framework-bridges) | `pip install piqrypt[langchain]` etc. |
| Vigil dashboard | ✅ Stable | Standalone · port 8421 |
| TrustGate | ✅ Stable | Standalone · port 8422 |
| Trust-server | ✅ Production | `trust-server-ucjb.onrender.com` |

**v1.11.2** · Python 3.9–3.12 · Linux · macOS · Windows

---

## Standards implemented

| Standard | Purpose | Tier |
|----------|---------|------|
| Ed25519 (RFC 8032) | Agent signatures — STANDARD | All |
| ML-DSA-65 (NIST FIPS 204) | Post-quantum signatures — QUANTUM | Pro+ |
| SHA-256 and SHA-512 (NIST FIPS 180-4) | Hash chains (SHA-512 for AISS-2.1) | All |
| AES-256-GCM (NIST FIPS 197) | Key encryption at rest | Pro+ |
| scrypt N=2¹⁷ (RFC 7914) | Key derivation | Pro+ |
| RFC 3161 | Trusted timestamps (TSA) | Pro+ |
| RFC 8785 | JSON canonicalization | All |

---

## Threat model

PiQrypt helps detect after-the-fact modification, reordering or removal of events inside a hash chain, shows which key signed an event, and can show that an event existed before a given time when a timestamp token has been verified against a trust root you configure. Vigil flags statistical anomalies, and TrustGate can require a human decision before critical actions.

PiQrypt does **not** protect against compromised private keys, malicious logic before stamping, or fully compromised hosts. Removing the last events of a chain is not detectable without an external anchor. See [SECURITY.md](SECURITY.md) for the complete threat model.

---

## Pricing

| Tier | Agents | Events/month | Price (annual) | Key features |
|------|--------|-------------|----------------|-------------|
| **Free** | 3 | 10,000 | Free forever | AISS STANDARD, .pqz memory, Vigil read+write (2 bridges max), TrustGate demo mode |
| **Pro** | 50 | 500,000 | €390/year | QUANTUM, TSA RFC 3161, .pqz CERTIFIED, Vigil full, TrustGate manual |
| **Startup** | 50 | 1,000,000 | €990/year | All Pro + team workspace |
| **Team** | 150 | 5,000,000 | On request | All Startup + priority support |
| **Business** | 500 | 20,000,000 | On request | All Team + TrustGate full, SIEM, multi-org |
| **Enterprise** | Unlimited | Unlimited | On request | All Business + SSO, on-premise, SLA, air-gap |

Every installation can try Pro for 30 days with `piqrypt trial start`; see [docs/LICENSE-SYSTEM.md](docs/LICENSE-SYSTEM.md). The trial does not include PiQrypt external certifications (they are issued per certification credit); the local certified export of Pro (`piqrypt export --certified`) is available.

Buy Pro and see the current prices: [piqrypt.com/pricing](https://piqrypt.com/pricing)

**[→ Full pricing & feature comparison](TIERS_PRICING.md)**
**[→ Certification pricing (.pqz CERTIFIED)](CERTIFICATION_PRICING.md)**

---

## Scope and limits

PiQrypt signs events, chains them by hash and verifies them offline. It is not an audit, a certification, a legal service or a compliance programme. A `.pqz CERTIFIED` export carries an attestation signed by the issuer; `piqrypt certify-verify` checks the format version and that signature, and does not check the audit data inside the file. Cryptographic labels such as ML-DSA-65 name the algorithm being implemented, not a validation. See [docs/LIMITS_AND_POSTURE.md](docs/LIMITS_AND_POSTURE.md) for what each output means and does not mean.

---

## Telemetry

PiQrypt sends a small anonymous usage event (random installation ID, version, event name, operating system) to the PiQrypt Trust Server. It is enabled by default, announced on the first run of the `piqrypt` command, and never includes agent IDs, event payloads or keys. Turn it off with `piqrypt telemetry disable` or `PIQRYPT_TELEMETRY=0`. Details: [docs/TELEMETRY.md](docs/TELEMETRY.md).

---

## Documentation

| | |
|---|---|
| 🚀 Quick Start | [QUICK-START.md](QUICK-START.md) |
| 🔌 Integration Guide | [INTEGRATION.md](INTEGRATION.md) |
| 💰 Pricing | [TIERS_PRICING.md](TIERS_PRICING.md) |
| 🏅 Certification | [CERTIFICATION_PRICING.md](CERTIFICATION_PRICING.md) |
| 📐 AISS Specification | [docs/RFC_AISS_v2.0.md](docs/RFC_AISS_v2.0.md) |
| 📊 Trust Scoring | [docs/TRUST_SCORING_Technical_v2.1.md](docs/TRUST_SCORING_Technical_v2.1.md) |
| 🤝 A2A Handshake | [docs/A2A_HANDSHAKE_GUIDE.md](docs/A2A_HANDSHAKE_GUIDE.md) |
| 🔗 A2A Session Guide | [docs/A2A_SESSION_GUIDE.md](docs/A2A_SESSION_GUIDE.md) |
| 🔒 Security Policy | [SECURITY.md](SECURITY.md) |
| 🖥️ CLI Reference | `piqrypt --help` |
| ⚖️ Limits and posture | [docs/LIMITS_AND_POSTURE.md](docs/LIMITS_AND_POSTURE.md) |
| 📡 Telemetry | [docs/TELEMETRY.md](docs/TELEMETRY.md) |

---
⭐ **If PiQrypt is useful to you, a star helps others find it** — [star on GitHub](https://github.com/piqrypt/piqrypt)
[![GitHub Stars](https://img.shields.io/github/stars/piqrypt/piqrypt?style=social)](https://github.com/piqrypt/piqrypt)
---
## License

| Component | License |
|---|---|
| AISS spec | MIT |
| Framework bridges, CLI | Apache-2.0 |
| PiQrypt Core, Vigil, TrustGate | Elastic License 2.0 (ELv2) |
| Commercial (hosted/managed service) | [contact@piqrypt.com](mailto:contact@piqrypt.com) |

**IP:** e-Soleau [DSO2026006483](https://www.inpi.fr) (19/02/2026) · [DSO2026009143](https://www.inpi.fr) (12/03/2026)
**Contact:** [contact@piqrypt.com](mailto:contact@piqrypt.com) · 

---

<div align="center">

*PiQrypt does not change how agents think.*
*It records, verifiably and portably,*
*what they did, how they interacted, and whether a human approved it.*

**The trust layer for autonomous AI agents.**

[⭐ Star on GitHub](https://github.com/piqrypt/piqrypt) · [piqrypt.com](https://piqrypt.com) · [contact@piqrypt.com](mailto:contact@piqrypt.com)

</div>

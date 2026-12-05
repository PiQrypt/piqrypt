# PiQrypt audit plugin for Hermes Agent

> **Status:** Checked at each release (since 1.11.3).

**PiQrypt cryptographic audit trail plugin for [Hermes Agent](https://github.com/NousResearch/hermes-agent)**

Every tool call Hermes makes — `terminal`, `web_search`, `read_file`, and all others — is stamped with an Ed25519 signature and linked into a tamper-evident hash chain. The full audit trail is stored locally and visualized in Vigil (`localhost:8421`).

---

## What it does

| Hook | Event stamped |
|------|--------------|
| plugin load | `agent_initialized` |
| `on_session_start` | `session_start` |
| `pre_tool_call` | `tool_intent` (args hashed, never stored raw) |
| `post_tool_call` | `tool_result` (result hashed; same `tool_call_id` as the intent) |
| `pre_llm_call` | Injects recent PiQrypt memory context into the LLM turn |
| `on_session_end` | `session_end` with total event count (Hermes fires it at the end of each agent run) |

All events are signed with Ed25519, hash-chained (each event includes the hash of the previous one), and stored locally under `~/.piqrypt/agents/<agent name>/`. With a persistent identity the chain continues across Hermes restarts.

The plugin follows the Hermes hook contract (tool hooks receive `tool_name`, `args`, `result`, `tool_call_id`, … as keyword arguments) and never blocks or modifies a tool call.

---

## Installation

```bash
pip install piqrypt
hermes plugins enable piqrypt-audit
```

The plugin ships inside the `piqrypt` package and registers itself with Hermes as `piqrypt-audit`: there is no separate package to install.

Or from the PiQrypt source repo (the engine is still needed: `pip install piqrypt`):

```bash
pip install piqrypt
cp -r bridges/hermes ~/.hermes/plugins/piqrypt-audit
hermes plugins enable piqrypt-audit
```

---

## Identity setup

PiQrypt needs to know which agent identity to use for signing. Two options:

**Option 1 — Named agent (recommended)**
```bash
piqrypt identity create --name hermes   # creates the identity
export PIQRYPT_AGENT_NAME=hermes
export PIQRYPT_PASSPHRASE=...  # only if the key is encrypted
```

**Option 2 — Ephemeral (default)**
No configuration needed. A new keypair is generated each session.
The audit trail is still valid, but not linkable across sessions.

If the named identity cannot be loaded (unknown agent, wrong passphrase), the plugin logs an error and falls back to an ephemeral keypair.

---

## Monitoring with Vigil

```bash
piqrypt vigil          # opens the dashboard at localhost:8421
```

Vigil shows:
- VRS (Verification and Risk Score) per agent — real-time trust indicator
- Chain health — any hash break is immediately flagged CRITICAL
- Full signed event history, searchable and exportable

---

## Memory injection

On every LLM turn, the plugin injects the agent's recent signed event history
into the user message context. This gives Hermes cryptographically verifiable
recall of its own past actions — not just text summaries, but signed evidence.

The injected context looks like:
```
[PiQrypt memory — last 10 events]
2026-04-28T10:23:11  tool_intent    bash  params_hash=a3f2...
2026-04-28T10:23:12  tool_result    bash  result_hash=8c1d...  chain=ok
...
```

---

## Configuration

| Env var | Default | Description |
|---------|---------|-------------|
| `PIQRYPT_AGENT_NAME` | `hermes` | Agent name in `~/.piqrypt/agents/` (persistent identity + event store) |
| `PIQRYPT_PASSPHRASE` | — | Passphrase of the agent key, if encrypted |
| `PIQRYPT_MEMORY_DEPTH` | `10` | Number of recent events to inject per turn |
| `PIQRYPT_LOG_LEVEL` | `WARNING` (inside Hermes) | Engine log level; set `INFO` to see one line per stored event |

---

## Security properties

- **Non-repudiation** — every tool call is signed; Hermes cannot deny it happened
- **Tamper-evidence** — any retroactive modification breaks the hash chain
- **Privacy** — raw params and results are never stored; only their SHA-256 hashes
- **Local-first** — nothing leaves your machine; no server, no account required
- **Fail-open** — if an event cannot be stamped or stored, the error is logged and Hermes keeps running; the plugin never blocks a tool call
- **Post-quantum ready** — upgrade to ML-DSA-65 with `pip install piqrypt[post-quantum]`

---

## EU AI Act

PiQrypt can support the event logging (Art. 12) and the human oversight (Art. 14)
that the EU AI Act asks for high-risk AI systems. It does not make a system compliant.
See [piqrypt.com/eu-ai-act](https://piqrypt.com/eu-ai-act) for the mapping.

---

## Links

- [PiQrypt](https://piqrypt.com) — main project
- [AISS Standard](https://aiss-standard.org) — the underlying protocol (MIT)
- [Vigil dashboard](https://piqrypt.com/docs/vigil)
- [GitHub](https://github.com/piqrypt/piqrypt)
- [PyPI](https://pypi.org/project/piqrypt/)

---

## License

Apache-2.0 — see [LICENSE](../../LICENSE)

Copyright (c) 2026 PiQrypt Inc.  
IP protected by e-Soleau INPI DSO2026006483 and DSO2026009143.

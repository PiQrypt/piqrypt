# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Apache License, Version 2.0.
# See bridges/LICENSE or cli/LICENSE for full terms.

"""
Shared runtime for PiQrypt bridges — not part of the public API.

Provides:
- resolve_identity : normalise the three identity-specification styles
- get_chain        : return the shared Chain for (agent_id, store_name)
- Chain            : thread-safe, resumable stamping chain

Note on multi-process safety: the threading lock inside Chain protects concurrent
threads within one process.  Two *processes* writing to the same registered agent
storage at the same time can still fork the chain.  Use one process per registered
identity in production.
"""

import json
import os
import threading
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

try:
    import aiss as _pq
    from aiss.exports import export_audit_chain_to_file as _export_to_file
except ImportError:
    raise ImportError("piqrypt is required. Install with: pip install piqrypt")


# ── Identity resolution ────────────────────────────────────────────────────────

def resolve_identity(
    identity_file: Optional[str] = None,
    private_key: Optional[bytes] = None,
    agent_id: Optional[str] = None,
) -> Tuple[bytes, bytes, str, Optional[str]]:
    """
    Return (private_key, public_key, agent_id, store_name).

    Priority:
      1. identity_file  → unlock via IdentitySession; store_name = agent name
      2. private_key + agent_id  → derive public key; store_name = None
      3. nothing  → ephemeral keypair; store_name = None

    A missing or unloadable identity_file raises ValueError immediately.
    Never falls back to an ephemeral key when an identity was explicitly requested.
    """
    if identity_file is not None:
        return _resolve_from_file(identity_file)
    if (private_key is None) != (agent_id is None):
        raise ValueError(
            "private_key and agent_id must be given together "
            "(got only one of them)."
        )
    if private_key is not None:
        return _resolve_from_key(private_key, agent_id)
    priv, pub = _pq.generate_keypair()
    return priv, pub, _pq.derive_agent_id(pub), None


def _resolve_from_file(identity_file: str) -> Tuple[bytes, bytes, str, Optional[str]]:
    """
    Accept a registered agent name, or the path of a JSON file written by
    ``piqrypt identity create --output``.  For a JSON file, reads agent_id and
    finds the matching registered agent.  Unlocks with IdentitySession.
    """
    from aiss.identity_session import IdentitySession

    passphrase = os.environ.get("PIQRYPT_PASSPHRASE")

    expected_id = None
    p = Path(identity_file).expanduser()
    if p.suffix == ".json" and p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(
                f"Cannot read identity file '{identity_file}': {exc}"
            ) from exc
        expected_id = data.get("agent_id")
        agent_name = data.get("agent_name") or data.get("name")
        if not agent_name and expected_id:
            agent_name = _find_agent_by_id(expected_id)
        if not agent_name:
            raise ValueError(
                f"Cannot determine agent name from '{identity_file}'. "
                "File must contain 'agent_name', 'name', or a resolvable 'agent_id'."
            )
    else:
        agent_name = identity_file

    try:
        session = IdentitySession().unlock(agent_name, passphrase)
    except Exception as exc:
        raise ValueError(
            f"Cannot load identity '{identity_file}' (agent: {agent_name!r}): {exc}"
        ) from exc

    priv = session.private_key
    pub = session.public_key
    aid = session.agent_id
    if expected_id and aid != expected_id:
        raise ValueError(
            f"Identity file '{identity_file}' declares agent_id '{expected_id}' "
            f"but agent '{agent_name}' has agent_id '{aid}'."
        )
    return priv, pub, aid, agent_name


def _find_agent_by_id(agent_id: str) -> Optional[str]:
    """Scan ~/.piqrypt/agents/ for an agent whose identity.json matches agent_id."""
    from aiss.identity_session import AGENTS_DIR as agents_dir
    if not agents_dir.exists():
        return None
    for agent_dir in agents_dir.iterdir():
        if not agent_dir.is_dir():
            continue
        identity_path = agent_dir / "identity.json"
        if identity_path.exists():
            try:
                data = json.loads(identity_path.read_text(encoding="utf-8"))
                if data.get("agent_id") == agent_id:
                    return agent_dir.name
            except Exception:
                continue
    return None


def _resolve_from_key(private_key: bytes, agent_id: str) -> Tuple[bytes, bytes, str, Optional[str]]:
    """Derive the Ed25519 public key from raw private key bytes."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    pub = Ed25519PrivateKey.from_private_bytes(private_key).public_key().public_bytes_raw()
    expected = _pq.derive_agent_id(pub)
    if agent_id != expected:
        raise ValueError(
            f"agent_id '{agent_id}' does not match the private key "
            f"(derived agent_id is '{expected}')."
        )
    return private_key, pub, agent_id, None


# ── Chain registry ─────────────────────────────────────────────────────────────

_registry_lock = threading.Lock()
_registry: Dict[Tuple[str, Optional[str]], "Chain"] = {}


def get_chain(
    agent_id: str,
    store_name: Optional[str],
    private_key: bytes,
    public_key: bytes,
) -> "Chain":
    """Return the shared Chain for (agent_id, store_name), creating it if needed."""
    key = (agent_id, store_name)
    with _registry_lock:
        if key not in _registry:
            _registry[key] = Chain(agent_id, store_name, private_key, public_key)
        return _registry[key]


def chain_count() -> int:
    """Number of active chains in this process (useful for tests)."""
    with _registry_lock:
        return len(_registry)


def _reset_registry_for_tests() -> None:
    """Clear the chain registry.  Test isolation only — do not call in production."""
    with _registry_lock:
        _registry.clear()


def _all_chains() -> Dict[Tuple[str, Optional[str]], "Chain"]:
    """Snapshot of the registry for iteration.  Callers must hold _registry_lock."""
    with _registry_lock:
        return dict(_registry)


# ── Chain ──────────────────────────────────────────────────────────────────────

class Chain:
    """
    Thread-safe audit chain for one (agent_id, store_name).

    Resumes from stored events on creation so a restarted bridge continues an
    existing chain rather than forking it.
    """

    def __init__(
        self,
        agent_id: str,
        store_name: Optional[str],
        private_key: bytes,
        public_key: bytes,
    ):
        self._agent_id = agent_id
        self._store_name = store_name
        self._private_key = private_key
        self._public_key = public_key
        self._lock = threading.RLock()
        self._last_hash: Optional[str] = None
        self._resume()

    def _resume(self) -> None:
        try:
            tip = _pq.load_last_event(self._agent_id, agent_name=self._store_name)
            if tip:
                self._last_hash = _pq.compute_event_hash(tip)
        except Exception as exc:
            raise RuntimeError(
                f"Cannot resume the chain of agent '{self._agent_id}' "
                f"(store: {self._store_name!r}): stored history is unreadable "
                f"({type(exc).__name__}: {exc}). Refusing to restart from an empty "
                "chain, which would fork it."
            ) from exc

    def stamp(self, payload: Dict[str, Any], link_key: Optional[str] = None) -> Dict[str, Any]:
        """Stamp and store one event. Thread-safe.

        link_key: if given and the chain is not empty, payload[link_key] is set to the
        previous hash under the same file lock, so it always equals the event's previous_hash.
        The previous hash is read from storage on every call, so several processes can append
        to the same agent without forking its chain.
        """
        with self._lock:
            event = _pq.append_stamped_event(
                self._private_key,
                self._agent_id,
                payload,
                agent_name=self._store_name,
                link_key=link_key,
            )
            self._last_hash = _pq.compute_event_hash(event)
            return event

    def last_hash(self) -> Optional[str]:
        with self._lock:
            return self._last_hash

    def export(self, path: str) -> str:
        """Export the full chain to a JSON file and return the path."""
        with self._lock:
            identity = _pq.export_identity(self._agent_id, self._public_key)
            events = _pq.load_events(agent_id=self._agent_id, agent_name=self._store_name)
            _export_to_file(events, identity, path)
            return path

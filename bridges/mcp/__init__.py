# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Apache License, Version 2.0.
# See bridges/LICENSE or cli/LICENSE for full terms.

"""
piqrypt-mcp — PiQrypt bridge for Model Context Protocol (MCP)

Adds cryptographic audit trail to MCP tool calls, resource reads,
and prompt invocations. Every interaction is signed with Ed25519 and
hash-chained, so that a later change to a stamped event is detectable.

Install:
    pip install piqrypt[mcp]

Usage:
    from piqrypt.bridges.mcp import AuditedMCPClient
"""

__version__ = "1.1.0"
__author__  = "PiQrypt Contributors"
__license__ = "Apache-2.0"

import hashlib
import time
from typing import Any, Dict, Optional

try:
    import piqrypt as aiss
except ImportError:
    raise ImportError("piqrypt is required. Install with: pip install piqrypt")

from bridges import _runtime

# ── BridgeProtocol — contrat moteur AISS ──────────────────────────────────────
try:
    from aiss.bridge_protocol import BridgeProtocol, BridgeAction
    _BRIDGE_PROTOCOL_AVAILABLE = True
except ImportError:
    BridgeProtocol = object
    BridgeAction = None
    _BRIDGE_PROTOCOL_AVAILABLE = False


def _h(value: Any) -> str:
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


class AuditedMCPClient(BridgeProtocol):
    """
    MCP client with PiQrypt cryptographic audit trail.

    v1.1.0 — BridgeProtocol intégré :
        - Injection mémoire au démarrage (__aenter__)
        - Crochet TrustGate avant call_tool() (ne bloque aucune action dans cette version)
        - read_resource() et get_prompt() : pas de gate (lecture seule)

    Usage:
        client = AuditedMCPClient(
            server_url="http://localhost:8000",
            identity_file="~/.piqrypt/agent.json",
            agent_name="mcp_agent",
        )
        async with client:
            # Bloc mémoire disponible après __aenter__ :
            print(client.memory_context)
            result = await client.call_tool("search", {"query": "AAPL"})
    """

    def __init__(
        self,
        server_url: str = "http://localhost:8000",
        identity_file: Optional[str] = None,
        agent_name: Optional[str] = None,
        memory_depth: int = 10,
        enable_gate: bool = True,
    ):
        self.server_url = server_url
        self._priv, self._pub, self.piqrypt_id, _store = _runtime.resolve_identity(
            identity_file=identity_file,
        )
        self._chain = _runtime.get_chain(self.piqrypt_id, _store, self._priv, self._pub)
        self._event_count = 0
        self._enable_gate = enable_gate

        # Résolution nom agent
        self._agent_name = agent_name or _store or self.piqrypt_id[:16]

        # BridgeProtocol
        if _BRIDGE_PROTOCOL_AVAILABLE:
            BridgeProtocol.__init__(
                self,
                agent_name=self._agent_name,
                memory_depth=memory_depth,
            )

        # Bloc mémoire — chargé dans __aenter__ (contexte async)
        self.memory_context: str = ""

    # ── Context manager ───────────────────────────────────────────────────────

    async def __aenter__(self):
        # Injection mémoire au démarrage de la session MCP
        if _BRIDGE_PROTOCOL_AVAILABLE:
            self.memory_context = self.on_session_start()

        self._stamp("mcp_session_start", {
            "server_hash":     _h(self.server_url),
            "memory_injected": bool(self.memory_context),
        })
        return self

    async def __aexit__(self, *args):
        self._stamp("mcp_session_end", {
            "total_calls": self._event_count,
        })

    # ── Core stamping ─────────────────────────────────────────────────────────

    def _stamp(self, event_type: str, payload: Dict[str, Any]) -> str:
        full_payload = {
            "event_type": event_type,
            "agent_id":   self.piqrypt_id,
            **payload,
        }
        event = self._chain.stamp(full_payload, link_key="previous_event_hash")
        self._event_count += 1
        return _runtime._pq.compute_event_hash(event)

    # ── MCP operations ────────────────────────────────────────────────────────

    async def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Any:
        """
        Call an MCP tool with PiQrypt audit trail.

        v1.1.0 : crochet TrustGate avant l'appel (ne bloque aucune action dans cette version).
        Les tool calls passent par le crochet TrustGate (ne bloque aucune action dans cette version).
        Le crochet TrustGate ne bloque aucune action dans cette version.
        """
        # ── Gate TrustGate ────────────────────────────────────────────────────
        if self._enable_gate and _BRIDGE_PROTOCOL_AVAILABLE:
            action = BridgeAction(
                name=tool_name,
                payload={"args_hash": _h(arguments)},
            )
            allowed = self.on_action_gate(action)
            if not allowed:
                self._stamp("mcp_tool_blocked", {
                    "tool_name": tool_name,
                    "args_hash": _h(arguments),
                })
                raise RuntimeError(
                    f"[PiQrypt TrustGate] Tool '{tool_name}' bloqué. "
                    f"Consultez le dashboard TrustGate (port 8422)."
                )

        # ── Appel (inchangé) ──────────────────────────────────────────────────
        self._stamp("mcp_tool_call", {
            "tool_name": tool_name,
            "args_hash": _h(arguments),
            "ts":        time.time(),
        })
        try:
            result = await self._do_call_tool(tool_name, arguments)
            self._stamp("mcp_tool_result", {
                "tool_name":   tool_name,
                "result_hash": _h(result),
            })

            # Delta mémoire après chaque tool call réussi
            if _BRIDGE_PROTOCOL_AVAILABLE:
                delta = self.on_session_update()
                if delta:
                    self.memory_context = delta

            return result
        except RuntimeError:
            # Re-raise sans stamp supplémentaire (déjà stamped)
            raise
        except Exception as e:
            self._stamp("mcp_tool_error", {
                "tool_name":  tool_name,
                "error_type": type(e).__name__,
                "error_hash": _h(str(e)),
            })
            raise

    async def read_resource(self, uri: str) -> Any:
        """
        Read an MCP resource.
        Pas de gate — lecture seule, pas d'action irréversible.
        """
        self._stamp("mcp_resource_read_start", {
            "uri_hash": _h(uri),
            "ts":       time.time(),
        })
        result = await self._do_read_resource(uri)
        self._stamp("mcp_resource_read_complete", {
            "uri_hash":     _h(uri),
            "content_hash": _h(result),
        })
        return result

    async def get_prompt(self, name: str, arguments: Optional[Dict] = None) -> Any:
        """
        Get an MCP prompt.
        Pas de gate — récupération de template, pas d'action.
        """
        self._stamp("mcp_prompt_get", {
            "prompt_name": name,
            "args_hash":   _h(arguments or {}),
        })
        result = await self._do_get_prompt(name, arguments)
        self._stamp("mcp_prompt_result", {
            "prompt_name":   name,
            "messages_hash": _h(result),
        })
        return result

    # ── Override ces méthodes dans les sous-classes ───────────────────────────

    async def _do_call_tool(self, tool_name: str, arguments: Dict) -> Any:
        raise NotImplementedError(
            "Inject a real MCP client via subclass or composition"
        )

    async def _do_read_resource(self, uri: str) -> Any:
        raise NotImplementedError(
            "Inject a real MCP client via subclass or composition"
        )

    async def _do_get_prompt(self, name: str, arguments: Optional[Dict]) -> Any:
        raise NotImplementedError(
            "Inject a real MCP client via subclass or composition"
        )

    # ── Inspection / export ───────────────────────────────────────────────────

    @property
    def audit_event_count(self) -> int:
        return self._event_count

    @property
    def last_event_hash(self) -> Optional[str]:
        return self._chain.last_hash()

    def export_audit(self, path: str, agent_id: Optional[str] = None) -> str:
        """Export the audit chain to a JSON file."""
        if agent_id is not None:
            chain = _find_chain_by_agent_id(agent_id)
        else:
            chain = self._chain
        chain.export(path)
        return path

    def __repr__(self):
        return (
            f"AuditedMCPClient("
            f"server={self.server_url!r}, "
            f"id={self.piqrypt_id[:16]}...)"
        )


def _find_chain_by_agent_id(agent_id: str) -> "_runtime.Chain":
    chains = _runtime._all_chains()
    for (aid, _), chain in chains.items():
        if aid == agent_id:
            return chain
    raise ValueError(f"No active chain for agent_id='{agent_id}'")


def export_audit(path: str, agent_id: Optional[str] = None) -> str:
    """
    Export the full MCP audit trail to a JSON file.

    agent_id: select a specific agent when multiple chains are active.
              Omit to use the only active chain; raises if there are none or several.
    """
    chains = _runtime._all_chains()
    if agent_id is not None:
        chain = _find_chain_by_agent_id(agent_id)
    elif len(chains) == 0:
        raise RuntimeError("No active chain in this process. Create an AuditedMCPClient first.")
    elif len(chains) > 1:
        raise RuntimeError(
            f"Multiple active chains ({len(chains)}). Pass agent_id=... to select one."
        )
    else:
        chain = next(iter(chains.values()))
    chain.export(path)
    return path


__all__ = [
    "AuditedMCPClient",
    "export_audit",
]

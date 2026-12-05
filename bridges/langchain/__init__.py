# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Apache License, Version 2.0.
# See bridges/LICENSE or cli/LICENSE for full terms.

"""
piqrypt-langchain — PiQrypt bridge for LangChain

Adds Verifiable AI Agent Memory to LangChain agents, tools, and chains.
Every tool call, chain execution, and agent action is signed and
hash-chained, so that a later change to a stamped event is detectable.

Install:
    pip install "piqrypt[langchain]"

Usage:
    from piqrypt.bridges.langchain import PiQryptCallbackHandler, piqrypt_tool, stamp_chain
"""

__version__ = "1.1.0"
__author__ = "PiQrypt Contributors"
__license__ = "Apache-2.0"

import hashlib
import functools
from typing import Any, Dict, Optional

try:
    import piqrypt as aiss
except ImportError:
    raise ImportError(
        "piqrypt is required. Install with: pip install piqrypt"
    )

from bridges import _runtime

try:
    from langchain_core.callbacks import BaseCallbackHandler
    from langchain_core.outputs import LLMResult
except ImportError:
    raise ImportError(
        "langchain-core is required. Install with: pip install langchain-core"
    )

try:
    from langchain.agents import AgentExecutor
    _AGENT_EXECUTOR_AVAILABLE = True
except ImportError:
    AgentExecutor = None
    _AGENT_EXECUTOR_AVAILABLE = False

# ── BridgeProtocol — contrat moteur AISS ──────────────────────────────────────
try:
    from aiss.bridge_protocol import BridgeProtocol, BridgeAction
    _BRIDGE_PROTOCOL_AVAILABLE = True
except ImportError:
    # Compatibilité ascendante si bridge_protocol.py pas encore déployé
    BridgeProtocol = object
    BridgeAction = None
    _BRIDGE_PROTOCOL_AVAILABLE = False


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _h(value: Any) -> str:
    """SHA-256 hash of any value. Never stores raw content."""
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def _resolve_agent_name(identity_file, agent_id, agent_name, store_name=None):
    """
    Résout le nom lisible de l'agent pour BridgeProtocol.
    Priorité : agent_name explicite > nom du store résolu > agent_id > 'default'
    """
    if agent_name:
        return agent_name
    if store_name:
        return store_name
    if agent_id:
        return agent_id
    return "default"


# ─── PiQryptCallbackHandler ───────────────────────────────────────────────────

class PiQryptCallbackHandler(BaseCallbackHandler, BridgeProtocol):
    """
    LangChain callback handler that stamps every LLM call,
    tool call, and chain event with PiQrypt cryptographic proof.

    v1.1.0 — BridgeProtocol intégré :
        - Injection mémoire au démarrage (on_session_start)
        - Crochet TrustGate avant chaque tool call (on_action_gate) (ne bloque aucune action dans cette version)
        - Historique peer A2A sur on_chain_start si peer_agent_id détecté

    Usage:
        handler = PiQryptCallbackHandler(identity_file="my_agent")
        # agent created with: piqrypt identity create --name my_agent
        your_chain.invoke(inputs, config={"callbacks": [handler]})

        # Récupérer le bloc mémoire pour l'injecter dans le system prompt :
        system_prompt = BASE_PROMPT + handler.memory_context
    """

    # Fail closed: LangChain swallows handler exceptions unless raise_error is True,
    # which would let a blocked tool run anyway. A stamping failure therefore also
    # stops the user's chain.
    raise_error = True

    def __init__(
        self,
        identity_file: Optional[str] = None,
        private_key: Optional[bytes] = None,
        agent_id: Optional[str] = None,
        agent_name: Optional[str] = None,
        inject_memory: bool = True,
        memory_depth: int = 10,
        enable_gate: bool = True,
    ):
        # ── Identité cryptographique ──────────────────────────────────────────
        BaseCallbackHandler.__init__(self)
        self._pq_key, self._pub, self._pq_id, _store = _runtime.resolve_identity(
            identity_file=identity_file,
            private_key=private_key,
            agent_id=agent_id,
        )
        self._chain = _runtime.get_chain(self._pq_id, _store, self._pq_key, self._pub)

        # ── Résolution nom agent pour mémoire ────────────────────────────────
        self._agent_name = _resolve_agent_name(identity_file, agent_id, agent_name, _store)
        self._enable_gate = enable_gate

        # ── BridgeProtocol — accès mémoire + gate ────────────────────────────
        if _BRIDGE_PROTOCOL_AVAILABLE:
            BridgeProtocol.__init__(
                self,
                agent_name=self._agent_name,
                memory_depth=memory_depth,
            )

        # ── Compteur events ───────────────────────────────────────────────────
        self._event_count = 0

        # ── Injection mémoire au démarrage ────────────────────────────────────
        self.memory_context: str = ""
        if inject_memory and _BRIDGE_PROTOCOL_AVAILABLE:
            self.memory_context = self.on_session_start()

        # ── Event de démarrage ────────────────────────────────────────────────
        self._stamp({
            "event_type": "callback_handler_initialized",
            "framework": "langchain",
            "agent_name": self._agent_name,
            "memory_injected": bool(self.memory_context),
            "aiss_profile": "AISS-1",
        })

    # ── Stamp helper interne ──────────────────────────────────────────────────

    def _stamp(self, payload: Dict) -> None:
        """Stamp + store un event, met à jour le compteur."""
        self._chain.stamp(payload)
        self._event_count += 1

    # ── LLM events (inchangés) ────────────────────────────────────────────────

    def on_llm_start(self, serialized: Dict, prompts, **kwargs) -> None:
        """Stamp every LLM call start."""
        self._stamp({
            "event_type": "llm_start",
            "model": (serialized or {}).get("name") or kwargs.get("name") or "unknown",
            "prompt_hash": _h(prompts),
            "aiss_profile": "AISS-1",
        })

    def on_llm_end(self, response: LLMResult, **kwargs) -> None:
        """Stamp every LLM response."""
        self._stamp({
            "event_type": "llm_response",
            "response_hash": _h(response),
            "generation_count": len(response.generations),
            "aiss_profile": "AISS-1",
        })

    def on_llm_error(self, error: Exception, **kwargs) -> None:
        """Stamp LLM errors."""
        self._stamp({
            "event_type": "llm_error",
            "error_hash": _h(str(error)),
            "aiss_profile": "AISS-1",
        })

    # ── Tool events — GATE TRUSTGATE ─────────────────────────────────────────

    def on_tool_start(self, serialized: Dict, input_str: str, **kwargs) -> None:
        """
        Stamp every tool call start.
        v1.1.0 : crochet TrustGate avant l'exécution si enable_gate=True (ne bloque aucune action dans cette version).
        Le crochet TrustGate ne bloque aucune action dans cette version.
        """
        tool_name = (serialized or {}).get("name") or kwargs.get("name") or "unknown"

        # ── Gate TrustGate ────────────────────────────────────────────────────
        if self._enable_gate and _BRIDGE_PROTOCOL_AVAILABLE:
            action = BridgeAction(
                name=tool_name,
                payload={"input_hash": _h(input_str)},
            )
            allowed = self.on_action_gate(action)
            if not allowed:
                self._stamp({
                    "event_type": "tool_blocked_by_trustgate",
                    "tool_name": tool_name,
                    "input_hash": _h(input_str),
                    "aiss_profile": "AISS-1",
                })
                raise RuntimeError(
                    f"[PiQrypt TrustGate] Action '{tool_name}' bloquée. "
                    f"Consultez le dashboard TrustGate (port 8422)."
                )

        # ── Stamp normal ──────────────────────────────────────────────────────
        self._stamp({
            "event_type": "tool_start",
            "tool_name": tool_name,
            "input_hash": _h(input_str),
            "aiss_profile": "AISS-1",
        })

    def on_tool_end(self, output: str, **kwargs) -> None:
        """Stamp every tool call result."""
        self._stamp({
            "event_type": "tool_end",
            "output_hash": _h(output),
            "aiss_profile": "AISS-1",
        })

    def on_tool_error(self, error: Exception, **kwargs) -> None:
        """Stamp tool errors — important for audit."""
        self._stamp({
            "event_type": "tool_error",
            "error_hash": _h(str(error)),
            "aiss_profile": "AISS-1",
        })

    # ── Chain events — PEER CONTACT + DELTA MEMOIRE ──────────────────────────

    def on_chain_start(self, serialized: Dict, inputs: Dict, **kwargs) -> None:
        """
        Stamp chain start.
        v1.1.0 : si un peer_agent_id est détecté dans les inputs,
        charge l'historique A2A partagé (on_peer_contact).
        """
        peer_id = inputs.get("peer_agent_id") if isinstance(inputs, dict) else None

        peer_summary = ""
        if peer_id and _BRIDGE_PROTOCOL_AVAILABLE:
            peer_ctx = self.on_peer_contact(peer_id)
            peer_summary = peer_ctx.get("summary", "")

        self._stamp({
            "event_type": "chain_start",
            "chain_name": (serialized or {}).get("name") or kwargs.get("name") or "unknown",
            "inputs_hash": _h(inputs),
            "peer_agent_id": peer_id or "",
            "peer_known": bool(peer_summary),
            "aiss_profile": "AISS-1",
        })

        self.peer_context: str = peer_summary

    def on_chain_end(self, outputs: Dict, **kwargs) -> None:
        """
        Stamp chain completion.
        v1.1.0 : injection delta mémoire si la session est longue.
        """
        self._stamp({
            "event_type": "chain_end",
            "outputs_hash": _h(outputs),
            "aiss_profile": "AISS-1",
        })

        if _BRIDGE_PROTOCOL_AVAILABLE:
            delta = self.on_session_update()
            if delta:
                self.memory_context = delta

    def on_chain_error(self, error: Exception, **kwargs) -> None:
        """Stamp chain errors."""
        self._stamp({
            "event_type": "chain_error",
            "error_hash": _h(str(error)),
            "aiss_profile": "AISS-1",
        })

    # ── Agent events (inchangés) ──────────────────────────────────────────────

    def on_agent_action(self, action, **kwargs) -> None:
        """Stamp every agent action decision."""
        self._stamp({
            "event_type": "agent_action",
            "tool": action.tool,
            "tool_input_hash": _h(action.tool_input),
            "log_hash": _h(action.log),
            "aiss_profile": "AISS-1",
        })

    def on_agent_finish(self, finish, **kwargs) -> None:
        """Stamp agent completion."""
        self._stamp({
            "event_type": "agent_finish",
            "output_hash": _h(finish.return_values),
            "aiss_profile": "AISS-1",
        })

    # ── Propriétés publiques ──────────────────────────────────────────────────

    @property
    def piqrypt_id(self) -> str:
        return self._pq_id

    @property
    def audit_event_count(self) -> int:
        return self._event_count

    @property
    def last_event_hash(self) -> Optional[str]:
        return self._chain.last_hash()

    def export_audit(self, output_path: str = "langchain-audit.json", agent_id: Optional[str] = None) -> str:
        """Export the audit chain to a JSON file."""
        if agent_id is not None:
            chain = _find_chain_by_agent_id(agent_id)
        else:
            chain = self._chain
        chain.export(output_path)
        return output_path


# ─── AuditedAgentExecutor ─────────────────────────────────────────────────────

def _require_agent_executor():
    if not _AGENT_EXECUTOR_AVAILABLE:
        raise ImportError(
            "langchain AgentExecutor is not available. "
            "Install with: pip install langchain"
        )


if _AGENT_EXECUTOR_AVAILABLE:
    class AuditedAgentExecutor(AgentExecutor):
        """
        LangChain AgentExecutor with PiQrypt audit trail.
        Drop-in replacement for AgentExecutor.
        """

        model_config = {"arbitrary_types_allowed": True}

        def __init__(
            self,
            *args,
            identity_file: Optional[str] = None,
            private_key: Optional[bytes] = None,
            agent_id: Optional[str] = None,
            agent_name: Optional[str] = None,
            **kwargs,
        ):
            super().__init__(*args, **kwargs)
            self._pq_key, self._pub, self._pq_id, _store = _runtime.resolve_identity(
                identity_file=identity_file,
                private_key=private_key,
                agent_id=agent_id,
            )
            self._chain = _runtime.get_chain(self._pq_id, _store, self._pq_key, self._pub)
            self._agent_name = _resolve_agent_name(identity_file, agent_id, agent_name, _store)

        def invoke(self, input: Dict, **kwargs) -> Dict:
            """Invoke agent and stamp input + output."""
            self._chain.stamp({
                "event_type": "executor_invoke",
                "input_hash": _h(input),
                "aiss_profile": "AISS-1",
            })
            result = super().invoke(input, **kwargs)
            self._chain.stamp({
                "event_type": "executor_complete",
                "output_hash": _h(result),
                "previous_event_hash": self._chain.last_hash(),
                "aiss_profile": "AISS-1",
            })
            return result

        def export_audit(self, output_path: str = "langchain-audit.json") -> str:
            self._chain.export(output_path)
            return output_path

        @property
        def piqrypt_id(self) -> str:
            return self._pq_id
else:
    class AuditedAgentExecutor:
        """Placeholder raised when langchain is not installed."""
        def __init__(self, *args, **kwargs):
            _require_agent_executor()


# ─── piqrypt_tool decorator ───────────────────────────────────────────────────

def piqrypt_tool(
    tool_name: Optional[str] = None,
    identity_file: Optional[str] = None,
    private_key: Optional[bytes] = None,
    agent_id: Optional[str] = None,
    agent_name: Optional[str] = None,
):
    """Decorator: wrap any LangChain tool function with PiQrypt proof."""
    def decorator(func):
        _key, _pub, _id, _store = _runtime.resolve_identity(
            identity_file=identity_file,
            private_key=private_key,
            agent_id=agent_id,
        )
        _chain = _runtime.get_chain(_id, _store, _key, _pub)
        _name = tool_name or func.__name__

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            try:
                result = func(*args, **kwargs)
                _chain.stamp({
                    "event_type": "tool_complete",
                    "tool": _name,
                    "args_hash": _h(args),
                    "result_hash": _h(result),
                    "aiss_profile": "AISS-1",
                })
                return result
            except Exception as e:
                _chain.stamp({
                    "event_type": "tool_error",
                    "tool": _name,
                    "error_hash": _h(str(e)),
                    "aiss_profile": "AISS-1",
                })
                raise
        return wrapper
    return decorator


# ─── stamp_chain decorator ────────────────────────────────────────────────────

def stamp_chain(
    chain_name: str,
    identity_file: Optional[str] = None,
    private_key: Optional[bytes] = None,
    agent_id: Optional[str] = None,
    agent_name: Optional[str] = None,
):
    """Decorator: stamp any chain invocation with PiQrypt proof."""
    def decorator(func):
        _key, _pub, _id, _store = _runtime.resolve_identity(
            identity_file=identity_file,
            private_key=private_key,
            agent_id=agent_id,
        )
        _chain = _runtime.get_chain(_id, _store, _key, _pub)

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            _chain.stamp({
                "event_type": "chain_start",
                "chain": chain_name,
                "args_hash": _h(args),
                "aiss_profile": "AISS-1",
            })
            result = func(*args, **kwargs)
            _chain.stamp({
                "event_type": "chain_executed",
                "chain": chain_name,
                "result_hash": _h(result),
                "aiss_profile": "AISS-1",
            })
            return result
        return wrapper
    return decorator


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _find_chain_by_agent_id(agent_id: str) -> "_runtime.Chain":
    chains = _runtime._all_chains()
    for (aid, _), chain in chains.items():
        if aid == agent_id:
            return chain
    raise ValueError(f"No active chain for agent_id='{agent_id}'")


# ─── Convenience export ───────────────────────────────────────────────────────

def export_audit(output_path: str = "langchain-audit.json", agent_id: Optional[str] = None) -> str:
    """
    Export full audit trail for this session.

    agent_id: select a specific agent when multiple chains are active.
              Omit to use the only active chain; raises if there are none or several.
    """
    chains = _runtime._all_chains()
    if agent_id is not None:
        chain = _find_chain_by_agent_id(agent_id)
    elif len(chains) == 0:
        raise RuntimeError(
            "No active chain in this process. Create a PiQryptCallbackHandler first."
        )
    elif len(chains) > 1:
        raise RuntimeError(
            f"Multiple active chains ({len(chains)}). Pass agent_id=... to select one."
        )
    else:
        chain = next(iter(chains.values()))
    chain.export(output_path)
    return output_path


__all__ = [
    "PiQryptCallbackHandler",
    "AuditedAgentExecutor",
    "piqrypt_tool",
    "stamp_chain",
    "export_audit",
]

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) — DSO2026009143 (12/03/2026)

"""
piqrypt-hermes — PiQrypt plugin for Hermes Agent  v1.0.0

Hermes plugin that adds a cryptographic audit trail to every tool call.

How it works:
    - register()        → stamps agent_initialized (plugin load), loads memory context
    - on_session_start  → stamps session_start
    - pre_tool_call     → stamps tool_intent (before execution)
    - post_tool_call    → stamps tool_result (after execution, chained)
    - pre_llm_call      → injects recent PiQrypt memory into the LLM turn
    - on_session_end    → stamps session_end (fired by Hermes at the end of each agent run)

Hook payloads follow the Hermes observer-hook contract: tool hooks receive
tool_name / args / result (plus tool_call_id, session_id, ...) as keyword arguments.

Installation (pip):
    pip install piqrypt-hermes
    hermes plugins enable piqrypt-audit

Installation (directory):
    cp -r bridges/hermes ~/.hermes/plugins/piqrypt-audit
    hermes plugins enable piqrypt-audit

The agent identity is resolved in this order:
    1. PIQRYPT_AGENT_NAME env var  (persistent identity created with
       `piqrypt identity create`; PIQRYPT_PASSPHRASE if its key is encrypted)
    2. Auto-generated ephemeral keypair (keys NOT persisted)

Events are stored under ~/.piqrypt/agents/<PIQRYPT_AGENT_NAME or "hermes">/.
"""

__version__ = "1.0.0"
__author__  = "PiQrypt Contributors"
__license__ = "Apache-2.0"

import hashlib
import logging
import os
import threading
from typing import Any, Dict, Optional

logger = logging.getLogger("piqrypt.hermes")

# ── piqrypt import ────────────────────────────────────────────────────────────
# The engine (`aiss`, shipped inside the piqrypt wheel) exposes store_event,
# compute_event_hash and IdentitySession; the top-level `piqrypt` facade does not.
# The engine logger writes INFO lines to stdout, which would pollute the Hermes
# terminal on every tool call: default to WARNING while it is imported (restored
# afterwards so child processes are unaffected). PIQRYPT_LOG_LEVEL still wins.

_prev_log_level = os.environ.get("PIQRYPT_LOG_LEVEL")
os.environ.setdefault("PIQRYPT_LOG_LEVEL", "WARNING")
try:
    import aiss
    from aiss.identity_session import IdentitySession
    _PIQRYPT_AVAILABLE = True
except ImportError:
    _PIQRYPT_AVAILABLE = False
    IdentitySession = None
    logger.warning(
        "[piqrypt-hermes] piqrypt not installed — audit trail disabled. "
        "Run: pip install piqrypt"
    )

# ── BridgeProtocol (optional — graceful degradation) ─────────────────────────

try:
    from aiss.bridge_protocol import BridgeProtocol
    _BRIDGE_PROTOCOL_AVAILABLE = True
except ImportError:
    BridgeProtocol = object
    _BRIDGE_PROTOCOL_AVAILABLE = False

# Engine loggers are configured at import: put the environment back as we found it.
if _prev_log_level is None:
    os.environ.pop("PIQRYPT_LOG_LEVEL", None)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _h(value: Any) -> str:
    """SHA-256 of any value — never stores raw content."""
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def _resolve_identity():
    """
    Resolve the PiQrypt signing identity.

    Priority:
        1. PIQRYPT_AGENT_NAME — persistent identity of the named agent
                                (PIQRYPT_PASSPHRASE if its key is encrypted)
        2. Ephemeral keypair  — logged as WARNING (keys lost on restart)

    Returns (private_key, agent_id, store_name, session). `store_name` is the
    agent namespace events are stored under; `session` is the open
    IdentitySession (kept referenced by the plugin) or None when ephemeral.
    """
    if not _PIQRYPT_AVAILABLE:
        return None, None, None, None

    agent_name = os.environ.get("PIQRYPT_AGENT_NAME")

    if os.environ.get("PIQRYPT_IDENTITY_FILE"):
        logger.warning(
            "[piqrypt-hermes] PIQRYPT_IDENTITY_FILE is not supported — "
            "create the identity with `piqrypt identity create` and set PIQRYPT_AGENT_NAME."
        )

    try:
        if agent_name:
            session = IdentitySession().unlock_from_env()
            logger.info("[piqrypt-hermes] Identity loaded for agent '%s'", agent_name)
            return session.private_key, session.agent_id, agent_name, session

        # Ephemeral fallback
        priv, pub = aiss.generate_keypair()
        agent_id  = aiss.derive_agent_id(pub)
        logger.warning(
            "[piqrypt-hermes] No identity configured — using ephemeral keypair. "
            "Set PIQRYPT_AGENT_NAME for persistent identity."
        )
        return priv, agent_id, "hermes", None

    except Exception as exc:
        logger.error("[piqrypt-hermes] Identity resolution failed: %s", exc)
        priv, pub = aiss.generate_keypair()
        return priv, aiss.derive_agent_id(pub), "hermes", None


# ══════════════════════════════════════════════════════════════════════════════
# PiQryptAuditPlugin
# ══════════════════════════════════════════════════════════════════════════════

class _PiQryptAuditPlugin(BridgeProtocol if _BRIDGE_PROTOCOL_AVAILABLE else object):
    """
    Internal plugin state. One instance per Hermes session.

    Not exposed publicly — the Hermes plugin API uses the module-level
    register() function.
    """

    def __init__(self):
        (self._pq_key, self._pq_id,
         self._store_name, self._pq_session) = _resolve_identity()
        self._last_hash: Optional[str]  = None
        self._event_count: int          = 0
        self._memory_context: str       = ""
        self._session_id: Optional[str] = None
        # Hermes runs tool calls concurrently: stamp+store must be serialized,
        # otherwise two events share a previous_hash and the chain forks.
        self._lock = threading.RLock()

        agent_name = self._store_name or "hermes"
        self._resume_chain()

        if _BRIDGE_PROTOCOL_AVAILABLE and _PIQRYPT_AVAILABLE:
            BridgeProtocol.__init__(
                self,
                agent_name=agent_name,
                memory_depth=int(os.environ.get("PIQRYPT_MEMORY_DEPTH", "10")),
            )
            self._memory_context = self.on_session_start()

        self._stamp("agent_initialized", {
            "framework":       "hermes",
            "agent_name":      agent_name,
            "memory_injected": bool(self._memory_context),
            "aiss_profile":    "AISS-1",
        })

    # ── Internal stamp ────────────────────────────────────────────────────────

    def _resume_chain(self) -> None:
        """Continue this identity's stored chain across restarts (no-op if empty)."""
        if not _PIQRYPT_AVAILABLE or self._pq_key is None:
            return
        try:
            stored = aiss.load_events(agent_id=self._pq_id, agent_name=self._store_name)
            if stored:
                self._last_hash = aiss.compute_event_hash(stored[-1])
        except Exception as exc:
            logger.debug("[piqrypt-hermes] chain resume skipped: %s", exc)

    def _stamp(self, event_type: str, payload: Dict) -> Optional[Dict]:
        """Sign, chain and store one audit event. Noop if piqrypt unavailable."""
        if not _PIQRYPT_AVAILABLE or self._pq_key is None:
            return None

        full_payload = {"event_type": event_type, **payload}
        try:
            with self._lock:
                event = aiss.stamp_event(
                    self._pq_key, self._pq_id, full_payload,
                    previous_hash=self._last_hash,
                )
                aiss.store_event(event, agent_name=self._store_name)
                self._event_count += 1
                self._last_hash = aiss.compute_event_hash(event)
            return event
        except Exception as exc:
            logger.error("[piqrypt-hermes] stamp failed (%s): %s", event_type, exc)
            return None

    # ── Hook handlers ─────────────────────────────────────────────────────────

    def handle_session_start(self, session_id: str, **kwargs):
        self._session_id = session_id
        self._stamp("session_start", {
            "session_id":    session_id,
            "aiss_profile":  "AISS-1",
        })

    def handle_pre_llm_call(
        self,
        session_id: str,
        model: str,
        is_first_turn: bool,
        user_message: Optional[str] = None,
        **kwargs,
    ) -> Optional[Dict[str, str]]:
        """
        Inject recent PiQrypt memory into the current LLM turn.

        Hermes appends the returned 'context' string to the user message.
        On first turn: inject full memory block.
        On subsequent turns: inject delta only (events since last injection).
        """
        if not _PIQRYPT_AVAILABLE or not _BRIDGE_PROTOCOL_AVAILABLE:
            return None

        try:
            if is_first_turn:
                context = self._memory_context
            else:
                context = self.on_session_update()

            if context:
                return {"context": context}
        except Exception as exc:
            logger.debug("[piqrypt-hermes] memory injection skipped: %s", exc)

        return None

    # Hermes calls tool hooks with keyword arguments: tool_name, args, result,
    # task_id, session_id, tool_call_id, ... (`params` is the legacy spelling).
    # pre_tool_call is a fail-closed policy hook in Hermes: an exception here
    # would block the tool, so these handlers must never raise.

    def handle_pre_tool_call(
        self,
        tool_name: str = "",
        args: Optional[Dict] = None,
        **kwargs,
    ):
        """Stamp tool intent before execution."""
        try:
            if args is None:
                args = kwargs.get("params")
            self._stamp("tool_intent", {
                "tool_name":    tool_name,
                "params_hash":  _h(args),
                "tool_call_id": kwargs.get("tool_call_id"),
                "session_id":   self._session_id,
                "aiss_profile": "AISS-1",
            })
        except Exception as exc:
            logger.error("[piqrypt-hermes] pre_tool_call skipped: %s", exc)
        return None  # never block, never modify

    def handle_post_tool_call(
        self,
        tool_name: str = "",
        args: Optional[Dict] = None,
        result: Any = None,
        **kwargs,
    ):
        """Stamp tool result after execution, chained to the intent event."""
        try:
            if args is None:
                args = kwargs.get("params")
            self._stamp("tool_result", {
                "tool_name":    tool_name,
                "params_hash":  _h(args),
                "result_hash":  _h(result),
                "tool_call_id": kwargs.get("tool_call_id"),
                "session_id":   self._session_id,
                "event_count":  self._event_count,
                "aiss_profile": "AISS-1",
            })
        except Exception as exc:
            logger.error("[piqrypt-hermes] post_tool_call skipped: %s", exc)
        return None

    def handle_session_end(self, session_id: str, **kwargs):
        self._stamp("session_end", {
            "session_id":  session_id,
            "total_events": self._event_count,
            "aiss_profile": "AISS-1",
        })


# ── Singleton — one plugin instance per process ───────────────────────────────
_plugin: Optional[_PiQryptAuditPlugin] = None


def _get_plugin() -> Optional[_PiQryptAuditPlugin]:
    global _plugin
    if _plugin is None and _PIQRYPT_AVAILABLE:
        try:
            _plugin = _PiQryptAuditPlugin()
        except Exception as exc:
            logger.error("[piqrypt-hermes] Plugin init failed: %s", exc)
    return _plugin


# ══════════════════════════════════════════════════════════════════════════════
# Hermes plugin entry point
# ══════════════════════════════════════════════════════════════════════════════

def register(ctx):
    """
    Hermes plugin registration function.

    Called once by Hermes at startup when the plugin is enabled.
    Registers hooks that stamp every tool call and inject PiQrypt
    memory context into every LLM turn.
    """
    if not _PIQRYPT_AVAILABLE:
        # Surface the missing dependency as a Hermes tool warning, not a crash
        logger.warning(
            "[piqrypt-hermes] piqrypt not available — "
            "install with: pip install piqrypt"
        )
        return

    plugin = _get_plugin()
    if plugin is None:
        return

    ctx.register_hook("on_session_start", plugin.handle_session_start)
    ctx.register_hook("pre_llm_call",     plugin.handle_pre_llm_call)
    ctx.register_hook("pre_tool_call",    plugin.handle_pre_tool_call)
    ctx.register_hook("post_tool_call",   plugin.handle_post_tool_call)
    ctx.register_hook("on_session_end",   plugin.handle_session_end)

    logger.info(
        "[piqrypt-hermes] PiQrypt audit trail active — agent_id=%s",
        plugin._pq_id,
    )

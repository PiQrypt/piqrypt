# SPDX-License-Identifier: Elastic-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
"""
PiQrypt -- Trust & Continuity Layer for Autonomous AI Agents
AISS v2.0 Reference Implementation
"""

__version__ = "1.11.2"
__author__ = "PiQrypt Inc."
__email__ = "contact@piqrypt.com"
__license__ = "Elastic-2.0"
__url__ = "https://piqrypt.com"

try:
    from aiss import (  # noqa: F401
        generate_keypair, derive_agent_id,
        stamp_event, stamp_genesis_event,
        verify_signature, verify_event, export_identity,
        store_event, verify_chain, export_audit_chain,
        compute_event_hash,
    )
    from aiss.license import (  # noqa: F401
        get_tier, get_license_info, activate_license, is_pro,
    )
except ImportError:
    pass


def load_identity(path_or_name):
    """Load an agent identity from a JSON file path or by agent name."""
    import json
    from pathlib import Path
    p = Path(str(path_or_name))
    if p.suffix == ".json" and p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    from aiss.identity import load_agent_identity
    return load_agent_identity(str(path_or_name))


__all__ = [
    "__version__",
    "generate_keypair", "derive_agent_id",
    "stamp_event", "stamp_genesis_event",
    "verify_signature", "verify_event", "export_identity",
    "store_event", "verify_chain", "export_audit_chain", "compute_event_hash",
    "load_identity",
    "get_tier", "get_license_info", "activate_license", "is_pro",
]

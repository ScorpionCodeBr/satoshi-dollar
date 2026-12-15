"""SATD Phase 2 auto-roll keeper (decision engine slice).

Signet/test design only; see ``auto_roll.py`` for the spec mapping.
"""

from .auto_roll import (
    Action,
    Attestation,
    BreakerState,
    Decision,
    Trigger,
    VaultState,
    decide,
    roll_trigger_fires,
)

__all__ = [
    "Action",
    "Attestation",
    "BreakerState",
    "Decision",
    "Trigger",
    "VaultState",
    "decide",
    "roll_trigger_fires",
]

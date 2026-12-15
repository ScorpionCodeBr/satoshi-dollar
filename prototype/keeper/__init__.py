"""SATD Phase 2 keeper decision engines.

Signet/test design only; see ``auto_roll.py`` (roll/settle decisions) and
``stress_twap.py`` (stress-TWAP attested-price selection, DECISIONS.md
section 3) for the spec mapping.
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
from .stress_twap import (
    StressTwapSelection,
    circuit_breaker_fires,
    select_attested_price,
    stress_window_fires,
)

__all__ = [
    "Action",
    "Attestation",
    "BreakerState",
    "Decision",
    "StressTwapSelection",
    "Trigger",
    "VaultState",
    "circuit_breaker_fires",
    "decide",
    "roll_trigger_fires",
    "select_attested_price",
    "stress_window_fires",
]

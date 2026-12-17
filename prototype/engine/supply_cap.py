"""Autonomous supply-cap state machine (AUD-16), no admin key.

Tiers are constants in one immutable contract; a tier advances only
on conditions verifiable from anchored state: enough Bitcoin blocks
at the tier with no insurance draw and no depeg episode. A draw or
depeg resets the clean clock; nothing can raise a cap by signature,
and caps never fall (existing supply is never confiscated -- minting
simply stops at the cap). What this does NOT solve, stated plainly:
a critical bug still needs a new contract and voluntary migration,
oracle rotation is a separate timelocked process, and "depeg" needs
a market price source the protocol does not trustlessly have -- the
depeg input here is an attested event, so the machine is only as
honest as that attestation.
"""

CAP_TIERS_CENTS = (100_000_00, 1_000_000_00, 10_000_000_00)
CLEAN_BLOCKS_REQUIRED = 26_280  # ~6 months of Bitcoin blocks


class SupplyCap:
    def __init__(self, genesis_block):
        self.tier = 0
        self.clean_since_block = genesis_block
        self.events = []

    @property
    def cap_cents(self):
        return CAP_TIERS_CENTS[self.tier]

    def can_mint(self, supply_cents, amount_cents):
        return amount_cents > 0 and supply_cents + amount_cents <= self.cap_cents

    def record_adverse_event(self, block_height, kind):
        if kind not in ("insurance_draw", "depeg"):
            raise ValueError(f"unknown adverse event {kind!r}")
        self.clean_since_block = block_height
        self.events.append((block_height, kind))

    def try_advance(self, block_height):
        """Advance one tier iff the clean clock has run long enough."""
        if self.tier >= len(CAP_TIERS_CENTS) - 1:
            return False
        if block_height - self.clean_since_block < CLEAN_BLOCKS_REQUIRED:
            return False
        self.tier += 1
        self.clean_since_block = block_height
        self.events.append((block_height, f"tier_{self.tier}"))
        return True

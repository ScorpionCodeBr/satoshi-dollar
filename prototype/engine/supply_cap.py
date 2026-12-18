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

Wired into mint 2026-12-17 (`token_ledger.activate_vault` refuses a
mint that would take total supply, system accounts included, above
the tier). Three rules the wiring forced, each a hole in the unwired
machine:

* **The block clock never runs backwards.** The old machine accepted
  an adverse event at any height, so recording one at block 0 moved
  the clean clock's start into the past and a tier could advance at
  once. Heights are now validated integers, non-decreasing against
  every height the machine has accepted.
* **An internal loss dirties the clock by itself.** Insurance draws,
  haircuts and socialised settlement loss happen inside the ledger,
  with no block height attached; they set ``adverse_pending``, and no
  tier advances until a heighted adverse record restarts the clock.
  Nobody has to remember to report what the ledger already knows.
* **This tier cap is not the coverage cap.** The security profile
  (``prototype/judges/security_profile.py``) caps supply by posted
  stake, which can be far below a tier. That gate is
  ``stake_coverage.py``, wired into mint and roll under a regime
  declared at genesis; a mint under it must pass both, and nothing
  in this file alone may be read as "covered".
"""

CAP_TIERS_CENTS = (100_000_00, 1_000_000_00, 10_000_000_00)
CLEAN_BLOCKS_REQUIRED = 26_280  # ~6 months of Bitcoin blocks
ADVERSE_KINDS = ("insurance_draw", "depeg", "haircut", "socialised_loss")


def _check_block(value, what="block_height"):
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{what} must be a non-negative integer, "
                         f"not {value!r}")
    return value


class SupplyCap:
    def __init__(self, genesis_block):
        self.genesis_block = _check_block(genesis_block, "genesis_block")
        self.tier = 0
        self.clean_since_block = self.genesis_block
        self.last_block = self.genesis_block
        self.adverse_pending = False

    @property
    def cap_cents(self):
        return CAP_TIERS_CENTS[self.tier]

    def can_mint(self, supply_cents, amount_cents):
        for value, what in ((supply_cents, "supply_cents"),
                            (amount_cents, "amount_cents")):
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(f"{what} must be an integer, not {value!r}")
        return (supply_cents >= 0 and amount_cents > 0
                and supply_cents + amount_cents <= self.cap_cents)

    def _accept_height(self, block_height):
        _check_block(block_height)
        if block_height < self.last_block:
            raise ValueError(
                f"block height {block_height} regresses below the "
                f"latest accepted height {self.last_block}; the clean "
                f"clock never runs backwards")
        return block_height

    def mark_adverse(self):
        """A loss the ledger itself booked, with no height attached.

        The tier cannot advance again until a heighted adverse
        record restarts the clean clock at or after the last accepted
        height -- so an unreported draw blocks the advance instead
        of being forgotten by it.
        """
        self.adverse_pending = True

    def record_adverse_event(self, block_height, kind):
        if kind not in ADVERSE_KINDS:
            raise ValueError(f"unknown adverse event {kind!r}")
        self._accept_height(block_height)
        self.clean_since_block = block_height
        self.last_block = block_height
        self.adverse_pending = False

    def try_advance(self, block_height):
        """Advance one tier iff the clean clock has run long enough.

        One tier per call and the clock restarts at the advance, so
        sleeping through two clean periods never buys two tiers at
        once: each tier must be lived at, clean, in public.
        """
        self._accept_height(block_height)
        if self.tier >= len(CAP_TIERS_CENTS) - 1 or self.adverse_pending:
            return False
        if block_height - self.clean_since_block < CLEAN_BLOCKS_REQUIRED:
            return False
        self.tier += 1
        self.clean_since_block = block_height
        self.last_block = block_height
        return True

    def to_dict(self):
        return {"genesis_block": self.genesis_block, "tier": self.tier,
                "clean_since_block": self.clean_since_block,
                "last_block": self.last_block,
                "adverse_pending": self.adverse_pending}

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict) or set(data) != {
                "genesis_block", "tier", "clean_since_block",
                "last_block", "adverse_pending"}:
            raise ValueError("serialized supply cap has wrong shape")
        cap = cls(data["genesis_block"])
        tier = data["tier"]
        if not isinstance(tier, int) or isinstance(tier, bool) \
                or not 0 <= tier < len(CAP_TIERS_CENTS):
            raise ValueError(f"tier must be 0..{len(CAP_TIERS_CENTS) - 1}")
        if not isinstance(data["adverse_pending"], bool):
            raise ValueError("adverse_pending must be a bool")
        cap.tier = tier
        cap.clean_since_block = _check_block(data["clean_since_block"],
                                             "clean_since_block")
        cap.last_block = _check_block(data["last_block"], "last_block")
        if not cap.genesis_block <= cap.clean_since_block <= cap.last_block:
            raise ValueError("supply-cap heights are out of order")
        cap.adverse_pending = data["adverse_pending"]
        return cap

"""The mint wiring: no birth against a funding that is not live now.

``confirmation_tracking.py`` built the gate and named the residue
exactly: "no engine/minter calls ``require_live()`` yet -- the gate
exists, the mint wiring does not."  What that meant in code, measured
2026-12-18 before this module existed:

* The engine's only mint path, ``TokenLedger.activate_vault``, takes
  an opaque ``lock_proof_id``.  With the tracker still at
  ``broadcast_unseen`` -- no chain, no mempool, a broadcaster's word
  at most -- a direct call minted the canonical vault's whole
  1,000,000 cents, ``ACTIVE``.
* The same funding outpoint minted *twice*: vault ids are single-use
  in the ledger, lock proofs are not checked at all, so a second
  vault id against the identical ``txid:0`` took supply to
  2,000,000 cents on one 22,228,615-sat lock.
* The tracker alone is not a freshness proof.  A fresh tracker shown
  the six-confirmation chain thirty days later (``observed_at`` =
  creation + 2,592,000 s, tip header time creation + 4,200 s, the
  vault seven days from creation to maturity) answered ``live``:
  the headers were real, they were just old, and everything after
  that tip -- a reorg, a settlement spend, a refund -- was invisible
  by construction.  Its replay refusal only knows tips that same
  tracker instance saw superseded.

This module is the funding side's minter, and the shape is deliberate:
it does not accept a verdict, a state string, a confirmation count or
a cached ``live``.  ``LiveMinter.mint`` takes the tracker and the
evidence, calls ``observe`` itself at the mint instant, then
``require_live()`` on what was just re-derived -- so broadcast-only,
in-mempool, pinned, five of six confirmations, a double-spend in the
mempool or confirmed to terminal abort, a reorg that demoted a
formerly live vault, an expired free option, a too-late confirmation
and a vault output spent or leaving are all the tracker's own
refusals, arriving here before any ledger state moves.  On top of the
tracker, and only where the tracker is silent, the minter adds:

* **Freshness.**  The verified tip's header time must sit within a
  declared window of ``observed_at`` (default two hours each way:
  consensus already bounds a header at +2 h, and a tip older than
  two hours is a node that is behind, eclipsed or being replayed at,
  not a chain to mint against).  Header times are miner-claimed
  within median-time-past and that +2 h bound; the window is policy
  with that slack understood, exactly as the funding window is.
* **The tracker's policy has floors.**  A tracker is constructed by
  a caller, and a caller can construct a weak one -- one confirmation,
  a seven-day funding window -- and present its ``live`` with a
  straight face.  The minter refuses a tracker whose required depth
  is under six or whose window is past six hours, whatever its
  verdict says.  (Expected bits it cannot judge: that is the
  operator's chain, named in the seam below.)
* **No birth at or after maturity.**  A vault whose seven days are
  over is a settlement or a refund waiting to happen; minting
  fungible supply against it buys an obligation whose backing may
  leave in the next block.
* **Nothing about the vault is a caller parameter.**  Vault id,
  notional, stability rate and cycle and the lock proof
  (``txid:0``, the bridge's outpoint spelling) are derived from the
  frozen plan the tracker verified byte for byte.  A caller cannot
  present one vault's live funding and book another vault's
  notional, because there is no argument in which to say so.  The
  engine's cents buffer is its own ceiling arithmetic (576 cents on
  the canonical vault, where the exact 6,393 buffer satoshis are
  575.37 cents at ``P0``); the satoshis on chain are exact and are
  what the certificate records, and no caller buffer rides in.
* **One outpoint, one birth, read from the ledger itself.**  Before
  booking, every vault the ledger already holds is checked for this
  lock proof, so a second minter instance, a renamed vault or a
  vault booked directly against the same outpoint are all refused
  by the same scan.  (A direct booking under a *different* spelling
  of the proof is the seam below, not something this scan can see.)

A ledger refusal (coverage, cap, breaker, a bad account) burns
nothing: the observation stands -- it was a fact about a chain -- no
outpoint is consumed here, and the same evidence may be presented
again once the ledger's objection is answered, because the tracker
allows its current tip to be re-observed.

The signed birth certificate (2026-12-18, the funding half of the
engine's birth-proof regime).  Measured before it: a ledger that had
declared the regime at genesis refused this minter's genuinely live
six-confirmation canonical vault outright -- ``an opaque
lock_proof_id births nothing``, supply 0 -- because no funding caller
produced a certificate at all (no signing key in the constructor, no
signing name in the module).  The gate was honest and, for this
caller, a brick.  Now a minter constructed with ``verifier_secret``
pins that key for its whole life (no rotation method, no per-mint key
argument) and, only after its own live check above has passed whole --
re-observed, ``require_live()``, verdict cross-checked, tip fresh --
signs ``engine/birth_proof.py``'s certificate over exactly the
resolved birth and books with it: kind ``mint``, the frozen plan's
vault id, outpoint, terms hash and notional, the vault output's exact
22,228,615 satoshis on the canonical vault (the total UTXO, the
engine test's convention, never a per-side figure wearing the same
name), the pinned rate and cycle, the engine's ceiling buffer cents
(576 canonical, passed explicitly so the signed and booked amounts
are one number and the ledger still refuses an underfunded one), the
depth the tracker just re-derived, and ``verified_at`` the mint
instant.  No live, no signature: every refusal above happens before
anything is signed, a ledger refusal hands out no certificate to
replay elsewhere, and a retry re-observes and re-signs at its own
instant.  Fail-closed in both directions -- a signing minter refuses
an undeclared ledger (it will not quietly book the opaque birth its
key exists to prevent), a verifier the genesis declaration did not
pin, and a declared depth the live evidence does not reach; an
unsigned minter refuses a declared ledger by name instead of
discovering it as a ledger error.  Signing also sharpens the account
question the opaque path could leave to the caller: a certificate
over caller-typed account strings would let whoever can call ``mint``
have a live vault signed over to any name, so in signed mode both
accounts must name the frozen terms' own pubkeys, in either
convention already in the tree (the engine bridge's ``pk:`` +
compressed hex, the bridge wiring's ``xonly:`` + x-coordinate);
labels are refused.  The certificate (format v2) also carries the
ledger identity the engine derives from its pinned genesis -- read
from the ledger's own regime state, shape-checked here, never a
caller string -- and the resolved mint fee, so a copy is refused by
a second ledger that pinned the same key and no unsigned fee can be
booked under a signed lock (both measured open before v2: the copy
minted a second 1,000,000 cents at an unsigned 500 bps).  A genesis
cloned whole shares that identity by construction; the engine states
that limit, and this caller cannot sign it away.
Freshness likewise remains this verifier's check, as the engine
states: it has no chain clock, so an old certificate is stopped here
by never being signed over stale evidence, and after booking by the
nullifier, not by an engine expiry nobody built.  Key custody is a
labelled prototype seam: the secret lives in this process, test keys
only; no HSM or signing service exists.
  Format v3 (2026-12-18) binds
coverage and the oracle set too, and the reading must stay exact:
the coverage record signed here is the ledger gate's own derivation
from standing state over the operator's shard and price inputs
(never a caller satoshi), re-derived by the engine in the booking,
with signed exposure required to reach the frozen lock's satoshis
-- so the presenter can no longer swap shard, price or liability
after the signature, and an inflated price cannot price the lock
smaller than itself.  The price remains the operator's attestation
this key co-signs, not a venue check, and the oracle set is the
ledger's pinned id and epoch, no oracle signature; the engine
module states both limits.  Format v4 (2026-12-18): the minter
forwards optional tribunal ``bond_evidence`` untouched and signs the
bond set the ledger derives from it; a ledger that declared verified
coverage offered no evidence refuses the preview, so this caller
signs nothing against remembered or typed bonds, and the attested
regime signs ``verified_bonds: None`` by name.  A failed live check leaves the
tracker exactly where its evidence put it (a terminal abort is a
fact, not a mint side effect to roll back); the regime, account and
nullifier refusals all happen before the evidence is read, so they
poison no tracker.  Mints through one minter are serialised, the
ledger's atomicity being snapshot-and-restore rather than a lock;
several minters over one ledger in several threads are the engine's
seam.

The exact seam, stated so nobody mistakes this for the whole road.
The emulated production minter is ``prototype/bridge/engine_wiring.py``
(``_birth``): it verifies a lock on the bridge's own emulated chain
-- inclusion, depth, unspent, its own outpoint nullifier -- and then
calls ``activate_vault`` / ``roll_vault`` itself.  That chain knows
nothing of a frozen ``FundingPlan``, the six-hour funding window and
the free option it closes, mempool double-spends and anchor pins,
terminal abort, or a spend of the vault output still in the mempool.
Wiring the two together is bridge-area work, not done here: ``_birth``
must either book mints through ``LiveMinter.mint`` (passing its
consent-checked coverage, oracle set and fee, which this module
forwards untouched) or demand this module's certificate bound to the
record's outpoint and terms hash before it books.  Until then:

* The mint policy itself tightens only (2026-12-18): a loosened
  ``MintPolicy`` once signed a certificate over a 255,000-second-old
  tip and booked one-confirmation supply, measured; every bound now
  refuses past its published figure at construction.  What that does
  not close is named next, unchanged: the bridge caller and the
  direct ledger door are other areas' work, and theft registration
  is still not mandatory at birth -- this caller registers nothing
  with any tribunal, signed or not.
* ``TokenLedger.activate_vault`` called directly still accepts an
  opaque proof on a ledger that never declared the birth-proof
  regime.  The regime now exists (``engine/birth_proof.py``) and this
  caller satisfies it (above); making it the only door still needs
  the bridge caller to pin a key and sign after its own live check,
  which is bridge-area work, not done here.
* Rolls are wired here (2026-12-18, ``LiveMinter.roll`` over
  ``roll_tracking.py``'s frozen ``RollPlan`` and ``RollTracker``,
  whose docstring carries the measured before): the guard's own
  roll bytes re-derived live at the roll instant -- never a cached
  verdict from the mint, the guard or an earlier poll -- tip fresh,
  the predecessor read from the ledger and, under the regime,
  required to be the vault its signed birth commits to, one
  outpoint one birth, and a v4 certificate signed only then over
  exactly the resolved successor, kind ``roll``, fee zero by
  construction (there is no fee argument), coverage and verified
  bonds as the ledger derives them beside the predecessor's
  standing charge, a provoked ledger refusal leaking no
  certificate.  What remains the guard's is stated in
  ``roll_tracking.py``: the attested price and whether the roll was
  due, the successor bundle and its CET bytes, entry attestations
  and guard signatures are checked where the guard signs, not
  re-checked here -- this caller proves the frozen transaction
  confirmed and the successor stands, not that anyone was entitled
  to sign it.  The bridge caller still births rolls on its own
  emulated chain without this certificate, and a direct
  ``roll_vault`` on an undeclared ledger still takes an opaque
  string; key custody is the prototype seam above, unchanged.
* Account binding, opaque mode only, is the caller's.  Signed mode
  refuses any account that does not name the terms' pubkey (above);
  the opaque certificate still carries both pubkeys beside both
  accounts so the bridge's ``account_for`` rule can be checked where
  it lives, and this module invents no third convention.
* The evidence source must be the operator's own full node, for the
  tracker's stated reason: omission of a known conflict is
  undetectable in any evidence format.  Freshness bounds how old a
  tip may be; it does not prove the tip is the best chain.

Labelled emulation only: an in-memory ledger, regtest-shaped headers,
no network code, no mainnet, no real funds, nothing deployed.
"""

from __future__ import annotations

import sys
import threading
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
import birth_proof as bp  # noqa: E402
import confirmation_tracking as ct  # noqa: E402
import funding_v2 as fv  # noqa: E402
import roll_tracking as rt  # noqa: E402
from token_ledger import MINT_FEE_BPS as ENGINE_MINT_FEE_BPS  # noqa: E402

__all__ = ["MintRefused", "MintPolicy", "LiveMinter"]

# Consensus bounds a header time at two hours past a node's clock;
# the same two hours behind is the declared staleness policy (module
# docstring).  A policy constant, not a measured behaviour.
MAX_TIP_SKEW_SECONDS = 2 * 3600


class MintRefused(ValueError):
    """The mint said no; the message says which rule, and no supply moved."""


@dataclass(frozen=True)
class MintPolicy:
    """How old verified evidence may be at the mint instant.

    Both bounds default to the consensus +2 h figure.  Zero is
    refused: header times are miner-claimed and blocks arrive about
    every ten minutes, so a zero window is a minter that can never
    mint, dressed as strictness.
    """
    max_tip_age_seconds: int = MAX_TIP_SKEW_SECONDS
    max_tip_future_seconds: int = MAX_TIP_SKEW_SECONDS
    # Floors under the tracker's own policy, at the tracker's published
    # defaults: stricter trackers mint, weaker ones are refused whole.
    min_confirmations: int = 6
    max_funding_window_seconds: int = 6 * 3600

    def __post_init__(self):
        # Stricter only (2026-12-18).  Measured before: this policy was
        # itself caller-built and only checked >= 1, so the floors the
        # module docstring promises were one constructor argument from
        # gone -- ``MintPolicy(max_tip_age_seconds=7*86400)`` signed a
        # genuine birth certificate over a tip 255,000 seconds old
        # (1,000,000 cents ACTIVE, ``verified_at`` three days past the
        # headers), and ``min_confirmations=1`` beside a seven-day
        # window booked the same supply on one confirmation.  A caller
        # may tighten any bound; loosening one past the published
        # figure is refused at construction, before any evidence,
        # tracker or key is involved.  Bounds are named in the refusal,
        # never the caller's value: a hostile integer with 200,000
        # digits must refuse fast, not be formatted into the message
        # (past Python's digit limit that formatting raises its own
        # error, not this refusal).  The depth ceiling mirrors the
        # engine's birth-proof bound (``birth_proof.py``).
        bounds = {
            "max_tip_age_seconds": (1, MAX_TIP_SKEW_SECONDS),
            "max_tip_future_seconds": (1, MAX_TIP_SKEW_SECONDS),
            "min_confirmations": (bp.MIN_CONFIRMATIONS_FLOOR, 10 ** 9),
            "max_funding_window_seconds": (1, 6 * 3600),
        }
        for name, (low, high) in bounds.items():
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) \
                    or not low <= value <= high:
                raise MintRefused(
                    f"{name} must be an integer in {low}..{high}; a "
                    "mint policy may tighten the published floors, "
                    "never loosen them")


class LiveMinter:
    """Book vault births into a token ledger, live funding or nothing.

    The ledger is the engine's ``TokenLedger`` (or anything with its
    ``activate_vault`` / ``vault_ids`` / ``vault_record`` surface);
    it is passed in, never constructed here, because its regimes --
    supply cap, stake coverage, issuance state -- are declared by
    whoever owns it, and a minter that quietly made its own ledger
    would be a minter that chose its own rules.
    """

    def __init__(self, ledger, policy=None, *, verifier_secret=None):
        for method in ("activate_vault", "vault_ids", "vault_record"):
            if not callable(getattr(ledger, method, None)):
                raise MintRefused(
                    f"ledger has no {method}(); the minter books into "
                    "the engine's ledger, not into a lookalike")
        self._ledger = ledger
        # One mint at a time through this minter: the ledger's
        # atomicity is snapshot-and-restore, not a lock, so two
        # threads racing the same outpoint here could both pass the
        # nullifier scan before either books.  Several minters over
        # one ledger in several threads remain the engine's seam.
        self._lock = threading.Lock()
        self.policy = policy or MintPolicy()
        if not isinstance(self.policy, MintPolicy):
            raise MintRefused("policy must be a MintPolicy")
        # The verifier key, pinned at construction or absent: there is
        # no per-mint key argument and no rotation, so who this minter
        # signs as is decided once, by whoever built it, exactly as
        # the ledger pins whose signatures it takes at genesis.  The
        # secret is validated by the engine's own key code and never
        # logged, returned or put in a certificate.
        self._verifier_secret = None
        self.verifier_id = None
        if verifier_secret is not None:
            if not callable(getattr(ledger, "birth_proof_state", None)):
                raise MintRefused(
                    "a signing minter needs a ledger that can state "
                    "its birth-proof regime; signing into a lookalike "
                    "that cannot re-derive the certificate is theatre")
            try:
                self.verifier_id = bp.verifier_for_secret(verifier_secret)
            except bp.BirthProofRefused as exc:
                raise MintRefused(str(exc)) from exc
            self._verifier_secret = bytes(verifier_secret)

    # -- the birth-proof regime, checked before any evidence --------------
    def _regime(self):
        """The declared regime this mint must satisfy, or ``None``.

        Read at the mint instant, not cached at construction: a
        regime declared at genesis after this minter was built still
        governs it.  Both mismatches refuse whole -- a signing minter
        never downgrades to an opaque birth, and an unsigned one
        never pretends a declared ledger might take a string.
        """
        state = getattr(self._ledger, "birth_proof_state", None)
        regime = state() if callable(state) else {"required": False}
        # The real ledger always states this shape; anything else is
        # refused as a regime, never discovered as a KeyError halfway
        # through a mint or, worse, read loosely -- a string of
        # verifiers would make the pinned-key test a substring test,
        # and a depth under the engine floor is a gate somebody
        # lowered while building it.
        if not isinstance(regime, dict) \
                or not isinstance(regime.get("required"), bool):
            raise MintRefused("the ledger's birth-proof state is not "
                              "a regime; refused whole")
        if regime["required"]:
            verifiers = regime.get("verifiers")
            depth = regime.get("min_confirmations")
            if not isinstance(verifiers, (list, tuple)) or not verifiers \
                    or not all(isinstance(v, str) for v in verifiers) \
                    or not isinstance(depth, int) \
                    or isinstance(depth, bool) \
                    or depth < bp.MIN_CONFIRMATIONS_FLOOR \
                    or not isinstance(regime.get("ledger_id"), str) \
                    or len(regime["ledger_id"]) != 64 \
                    or any(c not in "0123456789abcdef"
                           for c in regime["ledger_id"]):
                raise MintRefused(
                    "the declared birth-proof regime carries no pinned "
                    "key list, a depth under the engine floor, or no "
                    "genesis-derived ledger identity to bind; "
                    "refused whole")
        if self._verifier_secret is None:
            if regime["required"]:
                raise MintRefused(
                    "the ledger declared the birth-proof regime and "
                    "this minter holds no verifier key; construct it "
                    "with the genesis-pinned secret, or it births "
                    "nothing here")
            return None
        if not regime["required"]:
            raise MintRefused(
                "this minter signs birth certificates and the ledger "
                "never declared the regime; it will not quietly book "
                "the opaque birth its key exists to prevent")
        if self.verifier_id not in regime["verifiers"]:
            raise MintRefused(
                f"verifier {self.verifier_id} is not pinned in the "
                "ledger's genesis declaration; a signature nobody "
                "pinned proves the presenter")
        return regime

    @staticmethod
    def _account_names_key(account, pubkey, what):
        pubkey = bytes(pubkey)
        if account not in ("pk:" + pubkey.hex(),
                           "xonly:" + pubkey[1:].hex()):
            raise MintRefused(
                f"{what} {account!r} does not name the frozen terms' "
                "pubkey ('pk:' + compressed hex or 'xonly:' + "
                "x-coordinate, the two conventions in the tree); a "
                "signed certificate over a caller-typed label would "
                "sign a live vault over to any name")

    # -- what a mint and a roll share, once --------------------------------
    # A roll is a birth with a predecessor; the nullifier, the policy
    # floors, tip freshness, the signature and the no-leak booking
    # must not grow a second copy that can drift from the mint's.
    def _refuse_used_outpoint(self, outpoint, what):
        for vault_id in self._ledger.vault_ids():
            if self._ledger.vault_record(vault_id)["lock_proof_id"] \
                    == outpoint:
                raise MintRefused(
                    f"{what} outpoint {outpoint} already birthed vault "
                    f"{vault_id!r}; one lock backs one supply, whatever "
                    "the second vault is called")

    def _check_tracker_policy(self, tracker):
        if tracker.policy.required_confirmations \
                < self.policy.min_confirmations \
                or tracker.policy.confirm_within_seconds \
                > self.policy.max_funding_window_seconds:
            # The floors are named, the tracker's own numbers are not:
            # they are caller integers with no bound, and formatting a
            # 200,000-digit window into the refusal is the hostile
            # cost, or past the digit limit a different exception.
            raise MintRefused(
                f"tracker policy is weaker than the mint floor "
                f"({self.policy.min_confirmations} confirmations, "
                f"{self.policy.max_funding_window_seconds}-second "
                "window); a caller who builds the gate does not get "
                "to lower it")

    def _fresh_tip_time(self, chain, observed_at):
        # From the tip header the tracker just verified (linkage,
        # work, merkle): its time is bytes 68..72, read here rather
        # than claimed in any summary.
        if not chain.blocks:
            raise MintRefused("live with no blocks is not a chain")
        tip_time = int.from_bytes(bytes(chain.blocks[-1].header)[68:72],
                                  "little")
        if observed_at - tip_time > self.policy.max_tip_age_seconds:
            raise MintRefused(
                f"verified tip is {observed_at - tip_time} seconds old "
                f"at the mint instant, past the "
                f"{self.policy.max_tip_age_seconds}-second policy; real "
                "headers from hours ago cannot see the reorg, spend or "
                "refund that followed them")
        if tip_time - observed_at > self.policy.max_tip_future_seconds:
            raise MintRefused(
                f"verified tip claims to be {tip_time - observed_at} "
                "seconds in the future, past the consensus slack the "
                "policy allows; a clock that far off mints nothing")
        return tip_time

    def _sign_birth(self, regime, verdict, *, kind, vault_id,
                    old_vault_id, user, hp_of_record, mint_cents,
                    outpoint, collateral_sats, terms_hash, fee_bps,
                    observed_at, coverage, bond_evidence):
        """The v4 certificate over exactly the resolved birth.

        Only ever called after live was re-derived and fresh.  The
        buffer cents are the engine's ceiling formula at the pinned
        rate and cycle, returned beside the certificate so signed and
        booked are one number -- and if the two formulas ever drift
        apart the ledger refuses an underfunded buffer or a
        mismatched certificate, never books a quieter amount than was
        signed.  The commitments are read from the ledger, never typed
        here: the issuing oracle set and epoch, the coverage record
        its gate derives, and -- under the verified regime, from the
        tribunal evidence forwarded untouched -- the derived bond
        set.  A verified ledger offered no evidence refuses the
        preview, so nothing is signed against remembered bonds.
        """
        if verdict["confirmations"] < regime["min_confirmations"]:
            raise MintRefused(
                f"live at {verdict['confirmations']} confirmations, "
                f"under the {regime['min_confirmations']} the ledger "
                "declared at genesis; no certificate is signed "
                "under the declared depth")
        issuance = getattr(self._ledger, "issuance_state", None)
        preview = getattr(self._ledger, "birth_commitments", None)
        if not callable(issuance) or not callable(preview):
            raise MintRefused(
                "the ledger declared the birth-proof regime but "
                "exposes no issuance state or coverage derivation; "
                "signing into a lookalike proves the lookalike")
        state = issuance()
        if not isinstance(state, dict) \
                or "oracle_set_id" not in state \
                or "oracle_epoch" not in state:
            raise MintRefused("the ledger's issuance state is not "
                              "the engine's shape; refused whole")
        buffer_cents = -(-mint_cents * fv.STABILITY_FEE_BPS_ANNUAL
                         * fv.BUFFER_DAYS // (10_000 * 365))
        commitments = preview(vault_id, mint_cents, buffer_cents,
                              fv.BUFFER_DAYS, coverage, bond_evidence)
        if not isinstance(commitments, dict) or set(commitments) != {
                "coverage", "verified_bonds"}:
            raise MintRefused("the ledger's birth commitments are "
                              "not the engine's shape; refused whole")
        try:
            certificate = bp.sign_birth_proof(
                self._verifier_secret, bp.build_birth_proof(
                    ledger_id=regime["ledger_id"], mint_fee_bps=fee_bps,
                    kind=kind, vault_id=vault_id,
                    old_vault_id=old_vault_id, user=user,
                    hp_of_record=hp_of_record, mint_cents=mint_cents,
                    outpoint=outpoint, collateral_sats=collateral_sats,
                    terms_hash=terms_hash,
                    stability_bps_annual=fv.STABILITY_FEE_BPS_ANNUAL,
                    stability_cycle_days=fv.BUFFER_DAYS,
                    stability_buffer_cents=buffer_cents,
                    confirmations=verdict["confirmations"],
                    verified_at=observed_at,
                    oracle_set_id=state["oracle_set_id"],
                    oracle_epoch=state["oracle_epoch"],
                    coverage=commitments["coverage"],
                    verified_bonds=commitments["verified_bonds"]))
        except bp.BirthProofRefused as exc:
            raise MintRefused(str(exc)) from exc
        return certificate, buffer_cents

    @staticmethod
    def _attempt_booking(call, extra):
        """Book, or hand back a refusal carrying no certificate.

        A ledger refusal hands out no certificate -- and a local is
        not enough for that claim in Python: a raised exception's
        traceback carries every frame it passes, certificate and all,
        so a caller who provoked a refusal (an oracle set nobody
        declared, say) could read the signed dict out of it and book
        or replay it elsewhere.  So the signed path returns type and
        message only, the certificate already dropped from ``extra``,
        and the caller clears its own local before re-raising outside
        any handler; a retry re-observes and re-signs.  The opaque
        path signed nothing and its refusal propagates whole.
        """
        try:
            return call(), None
        except Exception as exc:
            if "lock_proof" not in extra:
                raise
            refusal = (type(exc), exc.args)
            extra.pop("lock_proof", None)
            return None, refusal

    # -- the mint path ------------------------------------------------------
    def mint(self, tracker, chain, mempool=None, *, observed_at,
             user_account, hp_account, coverage=None, oracle_set_id=None,
             mint_fee_bps=None, bond_evidence=None):
        """One mint at a time (the lock's reason is in ``__init__``)."""
        with self._lock:
            return self._mint(
                tracker, chain, mempool, observed_at=observed_at,
                user_account=user_account, hp_account=hp_account,
                coverage=coverage, oracle_set_id=oracle_set_id,
                mint_fee_bps=mint_fee_bps, bond_evidence=bond_evidence)

    def _mint(self, tracker, chain, mempool=None, *, observed_at,
              user_account, hp_account, coverage=None, oracle_set_id=None,
              mint_fee_bps=None, bond_evidence=None):
        """Re-derive live from evidence, then book exactly that vault.

        ``coverage``, ``oracle_set_id`` and ``mint_fee_bps`` are the
        ledger's and the bridge's business and are forwarded
        untouched (the fee only when named, so the engine default
        stands where nobody negotiated another).  Everything the
        frozen plan already decided is derived, never accepted.
        Returns the ledger's vault record plus ``live_funding``, the
        serializable certificate of what was verified at the mint
        instant.
        """
        if not isinstance(tracker, ct.FundingTracker):
            raise MintRefused(
                "tracker must be a confirmation_tracking.FundingTracker; "
                "a verdict dictionary, a state string or a confirmation "
                "count is a claim, and claims do not mint")
        if not isinstance(observed_at, int) \
                or isinstance(observed_at, bool) or observed_at < 1:
            raise MintRefused("observed_at must be an integer >= 1")
        plan, terms = tracker.plan, tracker.plan.terms
        outpoint = f"{plan.txid_hex}:{fv.VAULT_VOUT}"

        # The regime and, in signed mode, the account binding, before
        # the evidence is read: a mismatch here is not cured by a
        # fresher chain, and nothing is observed on its behalf.
        regime = self._regime()
        if regime is not None:
            self._account_names_key(user_account, terms.user_pubkey,
                                    "user_account")
            self._account_names_key(hp_account, terms.hp_pubkey,
                                    "hp_account")

        # One outpoint, one birth -- asked of the ledger, before the
        # evidence is even read, so a spent nullifier cannot be
        # re-argued with a fresher chain.
        self._refuse_used_outpoint(outpoint, "funding")
        self._check_tracker_policy(tracker)

        if observed_at >= terms.maturity:
            raise MintRefused(
                f"observed_at {observed_at} is at or after maturity "
                f"{terms.maturity}; a vault whose seven days are over "
                "is a settlement or a refund, not backing for new supply")

        # The gate, at the mint instant, on evidence re-derived here:
        # observe() first, so no cached live survives a reorg, a
        # spend or an expiry the new evidence shows; require_live()
        # second, so every other state is the tracker's refusal.
        try:
            tracker.observe(chain, mempool, observed_at=observed_at)
            verdict = tracker.require_live()
        except ct.TrackingError as exc:
            raise MintRefused(str(exc)) from exc

        # Cross-check the verdict against the frozen plan.  The
        # tracker derives all of this itself; a minter that did not
        # look would be trusting the one object it exists to check.
        if verdict.get("state") != ct.LIVE \
                or verdict.get("txid") != plan.txid_hex \
                or verdict.get("vault_sats") != terms.vault_sats \
                or verdict.get("confirmations", 0) \
                < tracker.policy.required_confirmations:
            raise MintRefused(
                "live verdict does not name this frozen transaction, "
                "its exact vault output and the required depth; "
                "refused whole")

        tip_time = self._fresh_tip_time(chain, observed_at)

        # Only now, live re-derived and fresh, may anything be
        # signed.  Every field is the frozen plan's, the tracker's
        # just-verified verdict's, or arithmetic the ledger re-checks;
        # no caller field rides in.
        certificate = None
        extra = {} if mint_fee_bps is None else {"mint_fee_bps": mint_fee_bps}
        if bond_evidence is not None:
            extra["bond_evidence"] = bond_evidence
        if regime is not None:
            fee_bps = ENGINE_MINT_FEE_BPS if mint_fee_bps is None \
                else mint_fee_bps
            certificate, buffer_cents = self._sign_birth(
                regime, verdict, kind="mint",
                vault_id=terms.vault_id.hex(), old_vault_id=None,
                user=user_account, hp_of_record=hp_account,
                mint_cents=terms.mint_cents, outpoint=outpoint,
                collateral_sats=terms.vault_sats,
                terms_hash=terms.terms_hash.hex(), fee_bps=fee_bps,
                observed_at=observed_at, coverage=coverage,
                bond_evidence=bond_evidence)
            extra.update(stability_buffer_cents=buffer_cents,
                         mint_fee_bps=fee_bps, lock_proof=certificate)
        booked, refusal = self._attempt_booking(lambda: self._ledger.activate_vault(
            terms.vault_id.hex(), user_account, hp_account,
            terms.mint_cents, outpoint,
            stability_bps_annual=fv.STABILITY_FEE_BPS_ANNUAL,
            stability_cycle_days=fv.BUFFER_DAYS,
            coverage=coverage, oracle_set_id=oracle_set_id, **extra), extra)
        if refusal is not None:
            certificate = None
            raise refusal[0](*refusal[1])

        booked = dict(booked)
        booked["live_funding"] = {
            "label": "labelled emulation; operator-node evidence, "
                     "no mainnet, no real funds",
            "outpoint": outpoint,
            "txid": plan.txid_hex,
            "vault_id": terms.vault_id.hex(),
            "terms_hash": terms.terms_hash.hex(),
            "mint_cents": terms.mint_cents,
            "collateral_sats_per_side": terms.collateral_sats,
            "buffer_sats": terms.buffer_sats,
            "vault_sats": terms.vault_sats,
            "confirmations": verdict["confirmations"],
            "required_confirmations": verdict["required_confirmations"],
            "block_height": verdict["block_height"],
            "block_hash": verdict["block_hash"],
            "block_time": verdict["block_time"],
            "tip_height": verdict["tip_height"],
            "tip_hash": verdict["tip_hash"],
            "tip_time": tip_time,
            "funding_deadline": verdict["deadline"],
            "maturity": terms.maturity,
            "observed_at": observed_at,
            "user_pubkey": bytes(terms.user_pubkey).hex(),
            "hp_pubkey": bytes(terms.hp_pubkey).hex(),
            "user_account": user_account,
            "hp_account": hp_account,
            "alarms": list(verdict.get("alarms", ())),
        }
        if certificate is not None:
            # Public material -- terms and a signature, never the
            # secret -- so the birth can be audited against the
            # ledger's own verified summary.  Replaying it here dies
            # on the nullifier, and on another ledger by the genesis
            # identity inside it; what remains is the module
            # docstring's, stated.
            booked["birth_certificate"] = certificate
        return booked

    # -- the roll path --------------------------------------------------------
    def roll(self, tracker, chain, mempool=None, *, observed_at,
             hp_account=None, coverage=None, oracle_set_id=None,
             bond_evidence=None):
        """One roll at a time, under the mint's lock and rules."""
        with self._lock:
            return self._roll(
                tracker, chain, mempool, observed_at=observed_at,
                hp_account=hp_account, coverage=coverage,
                oracle_set_id=oracle_set_id, bond_evidence=bond_evidence)

    def _roll(self, tracker, chain, mempool=None, *, observed_at,
              hp_account=None, coverage=None, oracle_set_id=None,
              bond_evidence=None):
        """Re-derive the successor live, then book exactly that roll.

        There is no fee argument, because a roll charges no mint fee
        and the certificate signs zero; no user, notional, price or
        outpoint argument either -- the predecessor is read from the
        ledger, the price is the successor terms' own ``p0_cents``,
        and the frozen ``RollPlan`` (``roll_tracking.py``) decided
        every satoshi.  ``hp_account`` names the successor hedge
        provider only where it changes; ``coverage``,
        ``oracle_set_id`` and ``bond_evidence`` are forwarded as the
        mint forwards them.  Returns the ledger's roll record plus
        ``live_roll``, what was verified at the roll instant.
        """
        if not isinstance(tracker, rt.RollTracker):
            raise MintRefused(
                "tracker must be a roll_tracking.RollTracker; a funding "
                "tracker, a verdict dictionary or a confirmation count "
                "is a claim about another transaction, and claims do "
                "not roll")
        if not isinstance(observed_at, int) \
                or isinstance(observed_at, bool) or observed_at < 1:
            raise MintRefused("observed_at must be an integer >= 1")
        if not callable(getattr(self._ledger, "roll_vault", None)):
            raise MintRefused("ledger has no roll_vault(); the minter "
                              "books into the engine's ledger, not into "
                              "a lookalike")
        plan, old, new = tracker.plan, tracker.plan.old_terms, \
            tracker.plan.new_terms
        old_id, new_id = old.vault_id.hex(), new.vault_id.hex()
        old_outpoint = f"{plan.old_txid_hex}:{plan.old_vout}"
        outpoint = f"{plan.txid_hex}:{fv.VAULT_VOUT}"

        # The regime, the predecessor and the accounts, before the
        # evidence is read: none of these is cured by a fresher chain,
        # and a refusal here poisons no tracker.
        regime = self._regime()
        if old_id not in self._ledger.vault_ids():
            raise MintRefused(
                f"no vault {old_id!r} in this ledger; a roll spends a "
                "predecessor the books hold, never one a caller describes")
        record = self._ledger.vault_record(old_id)
        if record.get("lock_proof_id") != old_outpoint:
            raise MintRefused(
                f"the frozen roll spends {old_outpoint}, the ledger's "
                f"vault is locked at {record.get('lock_proof_id')!r}; a "
                "successor of some other lock, or of an opaque string "
                "no chain can spend, is not this vault's roll")
        if record.get("mint_cents") != old.mint_cents \
                or record.get("state") != "ACTIVE":
            raise MintRefused(
                f"predecessor is {record.get('state')!r} at "
                f"{record.get('mint_cents')!r} cents, the frozen terms "
                f"say ACTIVE at {old.mint_cents}; refused whole")
        proof = record.get("birth_proof")
        if regime is not None and not isinstance(proof, dict):
            raise MintRefused(
                "the ledger declared the birth-proof regime and the "
                "predecessor carries no verified birth; signing a "
                "successor onto an unproved lock proves the presenter")
        if isinstance(proof, dict) and (
                proof.get("terms_hash") != old.terms_hash.hex()
                or proof.get("collateral_sats") != old.vault_sats
                or proof.get("outpoint") != old_outpoint):
            raise MintRefused(
                "the old terms are not the terms the predecessor's "
                "signed birth commits to (terms hash, lock satoshis, "
                "outpoint); shares re-derived from other terms would "
                "split a vault that was never funded")
        if new_id in self._ledger.vault_ids():
            raise MintRefused(
                f"vault {new_id!r} already exists; vault ids are "
                "single-use, successor included")
        hp = record["hp_of_record"] if hp_account is None else hp_account
        if regime is not None:
            self._account_names_key(record["user"], new.user_pubkey,
                                    "the predecessor's user")
            self._account_names_key(hp, new.hp_pubkey, "hp_account")

        self._refuse_used_outpoint(outpoint, "successor")
        self._check_tracker_policy(tracker)
        if observed_at >= new.maturity:
            raise MintRefused(
                f"observed_at {observed_at} is at or after the "
                f"successor's maturity {new.maturity}; a successor "
                "whose seven days are over is a settlement or a refund, "
                "not backing to book")

        # The gate, at the roll instant, on evidence re-derived here:
        # no cached live from the mint, the guard or an earlier poll
        # survives a reorg, a rival spend of the predecessor, a
        # revoked top-up or a successor already leaving.
        try:
            tracker.observe(chain, mempool, observed_at=observed_at)
            verdict = tracker.require_live()
        except ct.TrackingError as exc:
            raise MintRefused(str(exc)) from exc
        if verdict.get("state") != ct.LIVE \
                or verdict.get("txid") != plan.txid_hex \
                or verdict.get("vault_sats") != new.vault_sats \
                or verdict.get("old_outpoint") != old_outpoint \
                or verdict.get("confirmations", 0) \
                < tracker.policy.required_confirmations:
            raise MintRefused(
                "live verdict does not name this frozen roll, the lock "
                "it spends, its exact successor and the required depth; "
                "refused whole")
        tip_time = self._fresh_tip_time(chain, observed_at)

        # Only now may anything be signed: kind ``roll``, the
        # predecessor by name, fee zero, the successor's whole lock
        # and terms hash, coverage and bonds as the ledger derives
        # them beside the predecessor's standing charge.
        certificate = None
        extra = {}
        if bond_evidence is not None:
            extra["bond_evidence"] = bond_evidence
        if regime is not None:
            certificate, buffer_cents = self._sign_birth(
                regime, verdict, kind="roll", vault_id=new_id,
                old_vault_id=old_id, user=record["user"], hp_of_record=hp,
                mint_cents=new.mint_cents, outpoint=outpoint,
                collateral_sats=new.vault_sats,
                terms_hash=new.terms_hash.hex(), fee_bps=0,
                observed_at=observed_at, coverage=coverage,
                bond_evidence=bond_evidence)
            extra.update(stability_buffer_cents=buffer_cents,
                         lock_proof=certificate)
        booked, refusal = self._attempt_booking(lambda: self._ledger.roll_vault(
            old_id, new_id, outpoint, new_hp_of_record=hp,
            stability_bps_annual=fv.STABILITY_FEE_BPS_ANNUAL,
            stability_cycle_days=fv.BUFFER_DAYS,
            coverage=coverage, oracle_set_id=oracle_set_id, **extra), extra)
        if refusal is not None:
            certificate = None
            raise refusal[0](*refusal[1])

        booked = dict(booked)
        booked["live_roll"] = {
            "label": "labelled emulation; operator-node evidence, "
                     "no mainnet, no real funds",
            "outpoint": outpoint, "old_outpoint": old_outpoint,
            "txid": plan.txid_hex, "old_vault_id": old_id,
            "new_vault_id": new_id,
            "old_terms_hash": old.terms_hash.hex(),
            "terms_hash": new.terms_hash.hex(),
            "mint_cents": new.mint_cents, "roll_price_cents": new.p0_cents,
            "old_vault_sats": old.vault_sats,
            "vault_sats": new.vault_sats, "amounts": plan.amounts,
            "confirmations": verdict["confirmations"],
            "required_confirmations": verdict["required_confirmations"],
            "block_height": verdict["block_height"],
            "block_hash": verdict["block_hash"],
            "block_time": verdict["block_time"],
            "tip_height": verdict["tip_height"],
            "tip_hash": verdict["tip_hash"], "tip_time": tip_time,
            "roll_deadline": verdict["deadline"],
            "maturity": new.maturity, "observed_at": observed_at,
            "user_pubkey": bytes(new.user_pubkey).hex(),
            "hp_pubkey": bytes(new.hp_pubkey).hex(),
            "user_account": record["user"], "hp_account": hp,
            "alarms": list(verdict.get("alarms", ())),
        }
        if certificate is not None:
            booked["birth_certificate"] = certificate
        return booked

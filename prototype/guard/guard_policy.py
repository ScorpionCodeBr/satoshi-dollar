"""Guard policy plumbing and the retired unbuffered form, in emulation.

**The unbuffered form is retired at the guard (2026-12-18).**  The
funding council refused it there (``funding/UNBUFFERED_DECISION.md``)
on the ground, among others, that "the guards will not sign" it --
and that ground was not yet true of this tree: ``BufferedGuardNode``
inherits this class, so the wired guard still carried all six
unbuffered acts as public methods, and an honest unbuffered setup
(canonical 11,111,111 sats a side, no buffer field at all) came back
``signed`` with a BIP 340 signature verifying under the guard key,
reproduced before this gate.  One form now, at the signing
chokepoint: ``_run`` refuses every unbuffered act by name before the
request is even read, settlement intake refuses the same way, and
the refusal is burned durably like any other.  A state file that
approved an unbuffered vault before the retirement changes nothing:
reopened under the policy node, its bundle, refund, roll, settlement
and distribution are all refused, so no pre-retirement memory can be
walked forward into a signature.  The acts below survive only on
:class:`LegacyUnbufferedGuardNode`, the labelled historical proof
the old tests and demo run on -- test keys, never wired, and nothing
it signs funds, mints or settles anywhere.  The policy node is
``buffered_guard.BufferedGuardNode``; this base alone signs nothing.

The historical text follows, as the proof it now is.

Gap 5 of ``AUDIT_REMEDIATION_2026-12-17.md``: "setup verification,
refund updates, cooperative-roll checks, and escrow burn-evidence
checking are specified; no running guard, keeper, or oracle set
exists."  This module is the guard's half of that sentence made
executable: one guard node with its own key and durable state that
decides SIGN or REFUSE for every live policy act of
``prototype/remediation/GUARDED_VAULT.md``, re-deriving every
condition itself and never trusting the request.

The acts, and what the guard re-derives before signing any of them:

1. **Setup terms** (before it would adaptor-sign anything): terms
   rebuilt from the primitive fields (vault id, collateral, maturity
   must match the claim), entry price authenticated by the v3 check
   under the *pinned* tier keys (``attestation_v3.verify_entry_price``,
   exact, no band), vault/escrow/HP scripts re-derived from the guard
   set and party keys (``taproot_scripts.py`` -- a declared escrow
   that is really the pair's address is refused), all 603 CET splits
   and the initial refund recomputed with the Rust integer waterfall,
   fee capped, refund schedule and CLTV fallback pinned by policy.
2. **Setup bundle** (before funding): the whole 21-subset x
   603-outcome bundle verified by ``combined_coverage.verify_bundle``
   (reused, not re-implemented), guard signatures distinct, bundle
   digest bound to this vault and refused if it was already bound to
   another.  Two phases on purpose: a guard must judge the terms
   *before* its own adaptor signatures exist, and the whole bundle
   *after* everyone's do; one act cannot honestly be both.
3. **Refund update**: sequential daily slot, never before its due
   time (a pair cannot burn future slots at a favourable price),
   attested price under the pinned set, split recomputed exactly and
   clamped to the committed 0.5x-8.0x range, decrementing locktime
   from the schedule the guard pinned at setup.
4. **Cooperative roll**: roll actually due (maturity or the keeper's
   +-30% trigger), attested price inside the committed range,
   successor verified whole (terms, entry price, scripts, bundle)
   with the same mint and ``P0`` equal to the attested price, and the
   amounts exactly the attested split rolled forward -- new vault,
   HP change to the pinned HP script, top-up and fee to the satoshi.
5. **Escrow distribution**: settlement first observed against the
   re-derived CET/refund escrow amount, then burns paid sats-native
   pro-rata at the rate fixed at settlement (order cannot improve a
   payout), burn evidence single-use durably, distribution refused
   inside the CLTV fallback margin.

State is per guard, durable, and burn-first: decisions and refusals
are persisted (flock, checksum, atomic rename, fsync -- the
``evidence_burn_store.py`` discipline) before a signature is
returned, a restart re-signs nothing, and an exact replay is refused
rather than re-issued (the coordinator keeps signatures; a guard
that re-issues on request is a signing oracle with a memory hole).

What the signature is, exactly: a real BIP 340 Schnorr signature
(``prototype/satd-oracle/bip340.py``) by the guard's own key over the
digest of the statement the guard re-derived.  It is **not** a
tapscript sighash signature: transaction construction and sighash
live in Rust, and wiring this policy to ``sign_plain`` over
``sighash_v2`` -- plus cryptographic ``verify_guard_adaptor`` over
every bundle signature, which structural bundle verification does
not do -- is the named next wiring, not claimed here.  Settlement
and burn evidence arrive signed by pinned observer keys because the
bridge (gap 7) does not exist; the arithmetic, replay and refusal
policy over that evidence is what is proved, the observers are the
labelled seam a real inclusion proof replaces.

Policy numbers the specification left open are decided below with
reasons, and listed as decisions in ``README.md`` beside this file.
Test keys only: no mainnet, no real funds, no token, no operators.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "coverage", _HERE.parent / "frost",
              _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import attestation_v3  # noqa: E402
import auto_roll  # noqa: E402
import bip340  # noqa: E402
import combined_coverage  # noqa: E402
import taproot_scripts  # noqa: E402

__all__ = [
    "GuardError", "GuardNode", "LegacyUnbufferedGuardNode",
    "UNBUFFERED_ACTS", "settle_sats", "split_outputs",
    "refund_schedule", "derive_terms", "bundle_digest",
    "settlement_evidence_digest", "burn_evidence_digest",
    "statement_digest", "redeem_fee_cents", "ANCHOR_SATS",
    "P2TR_DUST_SATS", "REFUND_UPDATES",
    "ESCROW_FALLBACK_AFTER_MATURITY_SECONDS",
    "GUARD_THRESHOLD", "PIN_SHARDS", "MAX_STORE_FILES",
    "MAX_EXTERNAL_HEAD_BYTES", "backup_guard_state",
    "restore_guard_state", "verify_external_head",
    "load_external_head",
]

# Mirrored from Rust (terms.rs / guarded.rs); a test parses those
# files and fails if any of these drift.
MATURITY_SECONDS = 604_800
ANCHOR_SATS = 240
P2TR_DUST_SATS = 330
MIN_COLLATERAL_V2_SATS = 8 * (P2TR_DUST_SATS + 1)
GUARD_THRESHOLD = 5
GUARD_COUNT = 7
SATS_PER_BTC = 100_000_000
REDEEM_FEE_BPS = 10            # engine token_ledger.REDEEM_FEE_BPS

# -- policy decisions the specification left open (README.md) -------
#: One update per day of the 7-day vault, slot k due at creation + k
#: days.  The specification says "daily" and "finite", no count.
REFUND_UPDATES = 7
#: "CLTV long fallback" had no number.  180 days after maturity:
#: far past any dispute or distribution window, still a bound on
#: dead-guard loss.  Distributions stop 7 days before it, so a
#: distribution transaction and the fallback never race.
ESCROW_FALLBACK_AFTER_MATURITY_SECONDS = 180 * 86_400
DISTRIBUTION_MARGIN_SECONDS = 7 * 86_400
#: A fee is a theft channel to a colluding miner, so it is capped.
#: Pre-signed CETs carry a P2A anchor anyone can CPFP, so their fee
#: need not be generous: 25 bps of the canonical 22.2M-sat vault is
#: 55,555 sats, about 157 sats/vB at the measured 352 vB.  Live acts
#: have no anchor to lean on and get 100 bps; past that, the honest
#: path in congestion is the anchored CET, not a blank cheque.
PRESIGNED_FEE_CAP_BPS = 25
LIVE_FEE_CAP_BPS = 100
MIN_SETTLEMENT_CONFIRMATIONS = 6
MAX_BURNS_PER_BATCH = 64
#: Declared ceilings, checked before the work they bound (response
#: speed is quality; SPEED.md in this directory has the numbers).
#: State: thousands of vault records fit; past this the guard
#: refuses to load or to write rather than parse an unbounded file
#: on every act.  Hex without a pinned length is a holder or
#: destination script, capped at 64 bytes by policy downstream.
MAX_STATE_BYTES = 16_000_000
MAX_HEX_FIELD_BYTES = 64
#: Every act of the retired form.  ``observe_settlement`` is intake,
#: not a signing act, and is refused at its own door; the other five
#: all pass the one signing chokepoint, ``GuardNode._run``.
UNBUFFERED_ACTS = frozenset({
    "setup_terms", "setup_bundle", "refund_update",
    "cooperative_roll", "escrow_distribution", "observe_settlement"})


class GuardError(ValueError):
    """The guard cannot be constructed, or its state cannot be trusted."""


class _Refuse(Exception):
    def __init__(self, reason, detail=""):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def _refuse(reason, detail=""):
    raise _Refuse(reason, detail)


def _require(condition, reason, detail=""):
    if not condition:
        _refuse(reason, detail)


def _is_int(value):
    # Magnitude ceiling: every sat, cent, timestamp and index here
    # fits far inside 128 bits.  An unbounded caller integer is not
    # a bigger refusal, it is a crash -- formatting 10**5000 into a
    # refusal detail raised ValueError (the 4,300-digit conversion
    # limit) instead of refusing by name, and arithmetic on
    # million-bit values is caller-priced work.
    return (isinstance(value, int) and not isinstance(value, bool)
            and value.bit_length() <= 128)


def _exact_keys(mapping, keys, what):
    _require(isinstance(mapping, dict), "malformed_request",
             f"{what} must be an object")
    # Count first, never enumerate the caller's keys: the detail
    # used to sort and format every one of them (300,000 keys made a
    # 3.2 MB detail, and refusal details are burned into durable
    # state, so one request bloated every later act; mixed-type
    # keys crashed with TypeError instead of a named refusal).
    _require(len(mapping) == len(keys) and set(mapping) == set(keys),
             "malformed_request",
             f"{what} fields must be exactly {sorted(keys)}")


def _int(mapping, field, *, low=None, high=None):
    value = mapping[field]
    _require(_is_int(value), "malformed_request", f"{field} must be an integer")
    if low is not None:
        _require(value >= low, "malformed_request", f"{field} below {low}")
    if high is not None:
        _require(value <= high, "malformed_request", f"{field} above {high}")
    return value


def _hex(mapping, field, nbytes=None):
    value = mapping[field]
    _require(isinstance(value, str), "malformed_request",
             f"{field} must be hex")
    # Length before decoding: a 10 MB string for a 33-byte key was
    # fully decoded and re-encoded before its size was judged.
    ceiling = 2 * (nbytes if nbytes is not None else MAX_HEX_FIELD_BYTES)
    _require(len(value) <= ceiling, "malformed_request",
             f"{field} must be at most {ceiling // 2} bytes")
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        _refuse("malformed_request", f"{field} is not hex")
    _require(raw.hex() == value, "malformed_request",
             f"{field} must be lowercase hex")
    if nbytes is not None:
        _require(len(raw) == nbytes, "malformed_request",
                 f"{field} must be {nbytes} bytes")
    return raw


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _digest(domain, value):
    return hashlib.sha256(domain.encode() + b"\x00" + _canonical(value)).digest()


def statement_digest(statement):
    """The 32 bytes a guard signs for one re-derived statement."""
    return _digest("SATD-GUARD-POLICY-STATEMENT-v1", statement)


def settlement_evidence_digest(fields):
    """Digest the pinned chain observer signs (gap 7 seam)."""
    return _digest("SATD-GUARD-SETTLEMENT-EVIDENCE-v1", fields)


def burn_evidence_digest(fields):
    """Digest the pinned burn observer signs (gap 7 seam)."""
    return _digest("SATD-GUARD-BURN-EVIDENCE-v1", fields)


# --------------------------------------------------------- Rust mirrors
def derive_terms(user_pubkey, hp_pubkey, p0_cents, mint_cents, created_at):
    """Rust ``VaultTerms::new`` derivations, or refusal."""
    _require(p0_cents > 0 and mint_cents > 0, "bad_terms",
             "price and notional must be positive")
    _require(user_pubkey[1:] != hp_pubkey[1:], "bad_terms",
             "user and HP keys share an x-coordinate; one secret "
             "controls both parties")
    collateral = mint_cents * SATS_PER_BTC // p0_cents
    _require(collateral >= MIN_COLLATERAL_V2_SATS, "bad_terms",
             f"collateral {collateral} below the v2 minimum "
             f"{MIN_COLLATERAL_V2_SATS}: the 8.0x user share would be dust")
    _require(collateral <= 21_000_000 * SATS_PER_BTC // 2, "bad_terms",
             "collateral exceeds half the money supply")
    h = hashlib.sha256()
    h.update(user_pubkey)
    h.update(hp_pubkey)
    for value in (p0_cents, mint_cents, created_at):
        h.update(value.to_bytes(8, "big"))
    return {
        "vault_id": h.hexdigest(),
        "user_pubkey": user_pubkey.hex(),
        "hp_pubkey": hp_pubkey.hex(),
        "p0_cents": p0_cents,
        "mint_cents": mint_cents,
        "collateral_sats": collateral,
        "created_at": created_at,
        "maturity": created_at + MATURITY_SECONDS,
    }


def settle_sats(terms, price_cents):
    """Rust ``cet::settle_sats``: floor, capped, HP by subtraction."""
    total = 2 * terms["collateral_sats"]
    user = min(total, terms["mint_cents"] * SATS_PER_BTC // price_cents)
    return user, total - user


def split_outputs(terms, user_sats, hp_sats, fee_sats):
    """Rust ``guarded::split_outputs`` with anchor, or refusal.

    Cost (fee + anchor) comes from the HP leg first, a dust HP leg
    folds into the effective fee, and conservation is strict:
    escrow + HP + anchor + effective fee == 2C.
    """
    total = 2 * terms["collateral_sats"]
    cost = fee_sats + ANCHOR_SATS
    hp_after = hp_sats - min(cost, hp_sats)
    from_user = max(0, cost - hp_sats)
    if hp_after <= P2TR_DUST_SATS:
        hp_after = 0
    _require(from_user < user_sats
             and user_sats - from_user > P2TR_DUST_SATS,
             "unrelayable_split",
             "fee+anchor leaves the escrow leg at or below dust")
    escrow = user_sats - from_user
    return {"escrow_sats": escrow, "hp_sats": hp_after,
            "anchor_sats": ANCHOR_SATS,
            "effective_fee_sats": total - escrow - hp_after - ANCHOR_SATS}


def refund_schedule(maturity, updates=REFUND_UPDATES):
    """Rust ``guarded::refund_schedule``: initial last, newest first."""
    day = 86_400
    return [maturity + 7 * day + (updates - i) * day
            for i in range(updates + 1)]


def _grid_price_cents(p0_cents, bps):
    return (p0_cents * bps + 5_000) // 10_000


def redeem_fee_cents(gross_cents):
    """The engine's redeem fee, its exact rule: ceiling in cents.

    ``ceil(gross * REDEEM_FEE_BPS / 10_000)``, the formula of
    ``token_ledger._redeem_fee_cents``, because this guard's claim
    is in cents too and a second rounding here would price the same
    burn two ways.  Floor made the fee optional in both places: at
    10 bps a 999-cent burn paid 0, and the burn is the holder's to
    slice -- gross need only be positive, the unbuffered evidence
    binds no account or nonce to aggregate by, a batch takes 64
    burns and batches repeat, and a 999-cent payout is nowhere near
    dust on a canonical escrow.  Ceiling is superadditive, so no
    slicing pays a smaller fee than the whole; a positive burn pays
    at least 1 cent with no separate minimum (a 1-cent burn claims
    0, the engine's stated dust price), the overcharge against
    exact 10 bps is strictly under 1 cent a burn and stays in the
    escrow residual, and multiples of 1,000 cents pay exactly what
    floor charged.  The buffered form keeps its own cumulative
    rational in satoshis, slice-proof the other way; the two agree
    on the rate, not to the satoshi, which the bridge reconciliation
    still has to name.
    """
    return -(-gross_cents * REDEEM_FEE_BPS // 10_000)


def bundle_digest(vault_id, entries):
    """Order-independent digest of the whole bundle, bound to a vault."""
    h = hashlib.sha256(b"SATD-GUARD-BUNDLE-v1\x00" + bytes.fromhex(vault_id))
    for entry in sorted(entries,
                        key=lambda e: (tuple(e.subset), e.outcome_index)):
        h.update(bytes(entry.subset))
        h.update(entry.outcome_index.to_bytes(4, "big"))
        h.update(bytes(entry.adaptor_point))
        h.update(bytes(entry.guard_ids))
        for signature in entry.guard_signatures:
            h.update(bytes(signature))
    return h.hexdigest()


# ------------------------------------------------------------ state store
# Per-vault storage (2026-12-18, closing the limit SPEED.md named:
# one JSON file loaded and rewritten whole on every act, so a guard
# driven to the 16 MB ceiling stopped signing).  The state path is
# now a small manifest; beside it, ``<name>.store/`` holds one
# checksummed file per vault, one per burned decision, one refusal
# segment per generation that refused, and one marker per global
# index entry.  An act reads and rewrites only the vaults it touches
# (at most two: a roll) plus the markers it checks.
#
# The global invariants the single file used to answer by scanning
# every vault are markers keyed by hash, never scans: a bundle's
# unbound content digest, a funding outpoint, and a burn nullifier
# each name the one vault that holds them.  Replay is the decision
# file itself.  Refusals were one segment file per refusing act,
# which no act read back -- volume could not price an act, but disk
# and inodes grew without a ceiling (measured: 340 bytes and one
# file per refusal, forever), so a flood's endgame was a full disk
# stopping every guard.  They are now one bounded ledger (below):
# exact counts and a digest chain per act/reason, the first and last
# few refusals of each kept verbatim, a declared ceiling on keys,
# entries and detail -- a flood changes counters, never the size of
# the store, and can evict no decision, claim or other reason's
# evidence, because those live in their own files and buckets.
# ``compact()`` absorbs legacy segments and crash temporaries,
# crash-safe; decisions, vaults and markers are not compactable
# (replay and claims are forever, and no superseded copy of any of
# them exists -- one file per digest, overwritten vaults, a journal
# deleted per act), so compaction audits them and touches none.
#
# Atomicity the single file gave for free is kept with a write-ahead
# journal: one checksummed journal carrying the whole act is fsynced
# before any file changes, applying it is idempotent, and a journal
# found on open is re-applied before anything is read -- a crash
# mid-act leaves the act whole or not at all, and the signature is
# still returned only after the commit.  File names are hashes of
# ids, so a caller-stated vault id is never a path.  Corruption is
# contained and named: a truncated or edited vault file refuses
# that vault's acts with a GuardError and no other vault's.  What
# per-file checksums cannot see is rollback of a whole file by
# whoever holds the disk.  The v3 manifest now pins the file counts
# and a digest chain over acts, so deletion, planting and a
# rolled-back manifest beside newer files are named at audit
# (snapshot/compact) instead of invisible; what stayed open, named
# in SPEED.md, was a same-count rollback of one file between audits
# and rollback of manifest and store together -- per-file pins
# would price every act by the whole store or need a sharded tree
# of their own, and the whole-store case needed an external
# monotonic witness, not this emulation.
#
# The sharded tree now exists (2026-12-18, v4).  Every state file
# -- vault, decision, marker, refusal ledger or legacy segment,
# migration marker -- is pinned by the sha256 of its exact bytes in
# one of 256 pin shards, and the manifest pins each shard's exact
# bytes, so an act is priced by the shards it touches, never the
# store.  A file is verified against its pin before it is parsed
# (size ceiling first, then hash, then JSON), an unpinned file
# where memory could stand is a named refusal, and opening a guard
# verifies every pin whole, fail-closed: a flipped byte, a
# re-checksummed edit (the per-file checksum is unkeyed, so before
# pins whoever held the disk could edit a record, recompute its
# checksum, and be believed -- reproduced), a truncation, a swap
# between files, a same-count rollback of one file, a deletion and
# a plant are all named before anything signs.  Containment inside
# a live process stays: acts verify the files they touch, so a
# vault corrupted mid-session refuses its own acts and no other
# vault's, and a corrupt ledger still never stops signing; the
# whole-store price is paid at open, snapshot, compact and backup,
# by name.  Beside the manifest a watermark file records the
# newest (generation, head) this guard ever committed, advanced
# inside every commit, so manifest and store rolled back together
# are refused as long as the watermark survives.  What pins cannot
# do, exactly: they are unkeyed, so whoever rewrites files, shards,
# manifest and watermark consistently has rewritten the memory --
# only a head pinned outside the disk (``snapshot()["head"]``, the
# backup tool's ``--expect-head``) closes that, and no sentence
# here claims otherwise.  State written before pins (v1/v2/v3)
# upgrades trust-on-first-use, named, once: its files must first
# pass their own checksums and the manifest's counts, then what is
# on disk at that open is what gets pinned, because nothing
# earlier pinned it; a v4 manifest with no watermark is refused,
# never silently re-witnessed.  ``guard_backup.py`` is the backup
# and restore tool this store lacked; its rules are with the code
# below.
#
# The head pinned outside the disk now exists as a signed object
# (2026-12-18), and reproducing the rewrite first showed the bare
# head was not enough: whoever held the disk edited a vault record
# (counter 1 to 999), re-checksummed it, updated its pin shard and
# the manifest's shard hash, and kept generation, head and
# watermark byte-identical, because nothing at open recomputes the
# act chain from the manifest -- so even a head witnessed outside
# the disk, or the backup tool's ``--expect-head``, would have
# believed the rewrite.  ``export_external_head`` therefore signs,
# with the guard's own BIP 340 key, a digest of the whole audited
# manifest -- guard, generation, head, counts and every pin-shard
# hash -- into a small file meant to live off this disk; opening
# with that head pinned verifies the signature against the pinned
# guard set before the store is touched, audits every pin, and
# then refuses by name a consistent rewrite (same generation and
# head included), a rollback behind the pin, a store past a stale
# pin, and a forged, truncated, oversized or other-guard head.
# The match is exact, deliberately: a head cannot prove ancestry,
# so a guard that legitimately advanced past its exported head is
# refused until the operator re-exports -- dropping the pin to do
# so is a deliberate operator act, never a silent fallback.  With
# no head pinned the behaviour is exactly the unkeyed one above,
# and nothing here claims otherwise.  Who holds the head file and
# the guard key, and how often the head is exported, are custody
# outside this emulation: a signer who also holds the disk, or a
# head left on it, closes nothing.  The file count gained the
# declared ceiling it lacked (``MAX_STORE_FILES``), judged by
# counting directory entries with an early stop before any file is
# sorted, hashed or parsed, and refused at commit before a guard
# can write memory its own open would refuse.
_MAX_ID_CHARS = 256
#: Pin shards: enough that a touched shard stays small at any store
#: this emulation reaches, few enough that the manifest's shard
#: hashes stay a few kilobytes rewritten per act.
PIN_SHARDS = 256
#: A journal carries at most one act: two vault records at the
#: per-file ceiling, its decisions, refusals and markers.
MAX_JOURNAL_BYTES = 40_000_000
#: Declared ceiling on pinned store files, derived from the pin
#: tree: 256 shards at an average 1,024 pins each (a shard blob of
#: roughly 150 KB, two orders under the per-file ceiling, so an act
#: rewriting its touched shards stays cheap) -- tens of thousands
#: of vaults with their decisions and markers, far past any store
#: this emulation reaches, and a number instead of "the store's own
#: history".  Past it the open audit refuses by counting entries,
#: never by hashing them; inside it the audit is linear by design.
MAX_STORE_FILES = PIN_SHARDS * 1_024
#: An external head is one small signed statement (the manifest is
#: digested, never carried); past this it is refused unread.
MAX_EXTERNAL_HEAD_BYTES = 4_096


def _no_duplicate_keys(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise ValueError(f"duplicate key {key!r} in guard state")
        record[key] = value
    return record


def _pin_shard(relative):
    return f"{hashlib.sha256(relative.encode()).digest()[0] % PIN_SHARDS:03d}"


def _valid_pin_path(relative):
    """A store-relative path a pin may name; never a traversal."""
    if relative == "migrated.json":
        return True
    parts = relative.split("/") if isinstance(relative, str) else []
    return len(parts) == 2 and parts[0] in (
        "vaults", "decisions", "index", "refusals") \
        and parts[1].endswith(".json") and not parts[1].startswith(".") \
        and len(parts[1]) <= 128


def _is_hex64(value):
    return isinstance(value, str) and len(value) == 64 and all(
        c in "0123456789abcdef" for c in value)


def _manifest_digest(guard_id, generation, head, counts, pins):
    """The whole manifest in one digest: pins and counts included.

    The act-chain head alone cannot witness the files at open,
    because a consistent rewrite keeps it byte-identical (measured
    in the store comment above); the pin-shard hashes are what the
    rewrite must move, so they are what the signature covers.
    """
    return _digest("SATD-GUARD-MANIFEST-v1",
                   {"guard_id": guard_id, "generation": generation,
                    "head": head, "counts": counts,
                    "pins": pins}).hex()


_EXTERNAL_HEAD_FIELDS = {
    "format", "version", "guard_id", "guard_xonly", "generation",
    "head", "counts", "files", "manifest_digest", "signature"}


def verify_external_head(statement, guard_xonly, guard_id=None):
    """One signed external head against a pinned guard key, or refusal.

    Verifiable anywhere, with no store in reach: exact fields and
    types first, then the guard's BIP 340 signature over the
    domain-separated statement.  A head signed by another guard, or
    edited in any field, is refused by name, never repaired.
    """
    if not isinstance(statement, dict) \
            or set(statement) != _EXTERNAL_HEAD_FIELDS \
            or statement.get("format") != "satd-guard-external-head" \
            or statement.get("version") != 1 \
            or not _is_int(statement.get("guard_id")) \
            or statement["guard_id"] not in range(1, GUARD_COUNT + 1) \
            or not _is_int(statement.get("generation")) \
            or statement["generation"] < 0 \
            or not _is_int(statement.get("files")) \
            or not 0 <= statement["files"] <= MAX_STORE_FILES \
            or not _is_hex64(statement.get("head")) \
            or not _is_hex64(statement.get("manifest_digest")) \
            or not _State._valid_counts(statement.get("counts")):
        raise GuardError("malformed external head; refusing it whole")
    if guard_id is not None and statement["guard_id"] != guard_id:
        raise GuardError(
            f"external head names guard {statement['guard_id']}, not "
            f"guard {guard_id}; another guard's memory witnesses "
            "nothing here")
    if statement.get("guard_xonly") != bytes(guard_xonly).hex():
        raise GuardError(
            "external head names another guard key; refusing a head "
            "this guard never signed")
    signature = statement.get("signature")
    if not isinstance(signature, str) or len(signature) != 128 \
            or any(c not in "0123456789abcdef" for c in signature):
        raise GuardError("malformed external head signature")
    body = {k: v for k, v in statement.items() if k != "signature"}
    if not bip340.schnorr_verify(
            bytes(guard_xonly),
            _digest("SATD-GUARD-EXTERNAL-HEAD-v1", body),
            bytes.fromhex(signature)):
        raise GuardError(
            "external head signature does not verify under the "
            "pinned guard key; a forged or edited head is refused, "
            "never weighed")
    return statement


def load_external_head(path, guard_xonly, guard_id=None):
    """Read one external-head file, ceiling first, then verify it."""
    path = Path(path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise GuardError(
            f"externally pinned head {path} is gone; refusing to "
            "open unpinned in silence") from None
    if path.is_symlink() or not path.is_file():
        raise GuardError("symlink or non-file at external head path")
    if info.st_size > MAX_EXTERNAL_HEAD_BYTES:
        raise GuardError(
            f"external head exceeds {MAX_EXTERNAL_HEAD_BYTES} bytes; "
            "refusing to read it")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        raw = os.read(fd, MAX_EXTERNAL_HEAD_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_EXTERNAL_HEAD_BYTES:
        raise GuardError("external head grew past its ceiling")
    try:
        statement = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except (ValueError, RecursionError) as exc:
        raise GuardError(f"unreadable external head: {exc}") from exc
    return verify_external_head(statement, guard_xonly, guard_id)


def _store_name(kind, key):
    return hashlib.sha256(
        f"SATD-GUARD-STORE-v2\0{kind}\0{key}".encode()).hexdigest() + ".json"


def _record_indexes(vault_id, record):
    """The global markers one vault record claims, or a named error.

    Derived from the record alone, at commit and at migration, so a
    marker can never claim what no record says.  A present but
    malformed claim is refused, never skipped in silence.
    """
    indexes = []
    content = record.get("bundle_content_digest")
    if content is not None:
        if not isinstance(content, str) or not 1 <= len(content) <= _MAX_ID_CHARS:
            raise GuardError("malformed bundle content digest in vault record")
        indexes.append(("bundle", content, vault_id))
    funding = record.get("funding")
    if funding is not None:
        if not isinstance(funding, dict) \
                or not isinstance(funding.get("txid"), str) \
                or len(funding["txid"]) > _MAX_ID_CHARS \
                or not _is_int(funding.get("vout")):
            raise GuardError("malformed funding outpoint in vault record")
        indexes.append(("funding",
                        f"{funding['txid']}:{funding['vout']}", vault_id))
    legs = (record.get("escrow") or {}).get("legs", {}) \
        if isinstance(record.get("escrow"), (dict, type(None))) else None
    if legs is None or not isinstance(legs, dict):
        raise GuardError("malformed escrow in vault record")
    for leg in legs.values():
        if not leg:
            continue
        nullifiers = leg.get("nullifiers") if isinstance(leg, dict) else None
        if not isinstance(nullifiers, list) or not all(
                isinstance(n, str) and 1 <= len(n) <= _MAX_ID_CHARS
                for n in nullifiers):
            raise GuardError("malformed burn nullifiers in vault record")
        indexes.extend(("nullifier", n, vault_id) for n in nullifiers)
    return indexes


# -- the bounded refusal ledger ---------------------------------------
# A refusal is audit, not security state: no act reads one back to
# decide anything, and the burn-first property that matters is the
# decision's.  So refusals get a declared ceiling instead of
# forever.  Per (act, reason) bucket: the exact count, first and
# last time, a digest chain over every refusal of the bucket
# (retained or not, so the sequence is pinned even where the text
# is not kept), and the first four and last four refusals verbatim
# -- a flood of one reason cannot evict another reason's evidence,
# and the first occurrences, which are the ones an auditor asks
# about, are never the ones dropped.  Keys are capped too (the
# policy reaches well under the cap; the store does not trust that),
# past which one overflow bucket counts the rest.  Worst case by
# construction: 257 buckets x 8 entries of capped detail, one file.
MAX_REFUSAL_KEYS = 256
REFUSAL_EXACT_PER_KEY = 8
MAX_REFUSAL_DETAIL_CHARS = 512


def _refusal_entry(raw):
    """One refusal in the ledger's shape, whatever the caller made."""
    raw = raw if isinstance(raw, dict) else {}
    def name(value):
        return value if isinstance(value, str) and 1 <= len(value) <= 64 \
            else "<malformed>"
    detail = raw.get("detail")
    if not isinstance(detail, str):
        detail = "<non-text detail>"
    elif len(detail) > MAX_REFUSAL_DETAIL_CHARS:
        detail = (detail[:256] + f"\u2026[{len(detail)} chars sha256="
                  + hashlib.sha256(detail.encode()).hexdigest() + "]")
    at = raw.get("at")
    return {"act": name(raw.get("act")), "at": at if _is_int(at) else None,
            "reason": name(raw.get("reason")), "detail": detail}


def _ledger_new(guard_id, absorbed_through=0):
    return {"format": "satd-guard-refusal-ledger", "version": 1,
            "guard_id": guard_id, "absorbed_through": absorbed_through,
            "total": 0, "buckets": {}, "overflow": None}


def _ledger_add(ledger, raw):
    entry = _refusal_entry(raw)
    key = entry["act"] + "\x00" + entry["reason"]
    bucket = ledger["buckets"].get(key)
    if bucket is None and len(ledger["buckets"]) < MAX_REFUSAL_KEYS:
        bucket = ledger["buckets"][key] = {
            "act": entry["act"], "reason": entry["reason"], "count": 0,
            "first_at": entry["at"], "last_at": entry["at"],
            "chain": "0" * 64, "exact": []}
    if bucket is None:
        bucket = ledger["overflow"] or {
            "act": None, "reason": None, "count": 0,
            "first_at": entry["at"], "last_at": entry["at"],
            "chain": "0" * 64, "exact": []}
        ledger["overflow"] = bucket
    seq = ledger["total"]
    bucket["chain"] = hashlib.sha256(
        b"SATD-GUARD-REFUSAL-CHAIN-v1\x00" + bucket["chain"].encode()
        + _canonical({"seq": seq, **entry})).hexdigest()
    bucket["count"] += 1
    bucket["last_at"] = entry["at"]
    exact = bucket["exact"] + [{"seq": seq, **entry}]
    if len(exact) > REFUSAL_EXACT_PER_KEY:
        half = REFUSAL_EXACT_PER_KEY // 2
        exact = exact[:half] + exact[-half:]
    bucket["exact"] = exact
    ledger["total"] = seq + 1


def _ledger_exact(ledger):
    kept = [e for b in list(ledger["buckets"].values())
            + ([ledger["overflow"]] if ledger["overflow"] else [])
            for e in b["exact"]]
    return [{k: e[k] for k in ("act", "at", "reason", "detail")}
            for e in sorted(kept, key=lambda e: e["seq"])]


def _ledger_summary(ledger):
    def view(bucket):
        return None if bucket is None else {
            **{k: bucket[k] for k in ("act", "reason", "count",
                                      "first_at", "last_at", "chain")},
            "exact_retained": len(bucket["exact"])}
    return {"total": ledger["total"],
            "buckets": [view(ledger["buckets"][k])
                        for k in sorted(ledger["buckets"])],
            "overflow": view(ledger["overflow"]),
            "ceilings": {"keys": MAX_REFUSAL_KEYS,
                         "exact_per_key": REFUSAL_EXACT_PER_KEY,
                         "detail_chars": MAX_REFUSAL_DETAIL_CHARS}}


def _validate_ledger(ledger):
    """The ledger's own shape, or a named refusal; checksum is not shape."""
    def bad():
        raise GuardError("malformed guard refusal ledger")
    if not _is_int(ledger["total"]) or ledger["total"] < 0 \
            or not _is_int(ledger["absorbed_through"]) \
            or ledger["absorbed_through"] < 0 \
            or not isinstance(ledger["buckets"], dict) \
            or len(ledger["buckets"]) > MAX_REFUSAL_KEYS:
        bad()
    buckets = list(ledger["buckets"].values()) + \
        ([ledger["overflow"]] if ledger["overflow"] is not None else [])
    counted = 0
    for bucket in buckets:
        if not isinstance(bucket, dict) or set(bucket) != {
                "act", "reason", "count", "first_at", "last_at",
                "chain", "exact"} \
                or not _is_int(bucket["count"]) or bucket["count"] < 1 \
                or not isinstance(bucket["chain"], str) \
                or len(bucket["chain"]) != 64 \
                or not isinstance(bucket["exact"], list) \
                or len(bucket["exact"]) > REFUSAL_EXACT_PER_KEY \
                or not all(isinstance(e, dict) and set(e) == {
                    "seq", "act", "at", "reason", "detail"}
                    and _is_int(e["seq"]) and e["seq"] >= 0
                    and all(isinstance(e[k], str) and len(e[k]) <= 64
                            for k in ("act", "reason"))
                    and (e["at"] is None or _is_int(e["at"]))
                    and isinstance(e["detail"], str)
                    and len(e["detail"]) <= MAX_REFUSAL_DETAIL_CHARS + 90
                    for e in bucket["exact"]):
            bad()
        counted += bucket["count"]
    if counted != ledger["total"]:
        bad()
    return ledger


class _LazyVaults:
    """The vaults of one transaction: loaded one by one, on touch."""

    def __init__(self, state):
        self._state, self.loaded, self._original = state, {}, {}

    def _load(self, vault_id):
        if not isinstance(vault_id, str) \
                or not 1 <= len(vault_id) <= _MAX_ID_CHARS:
            return None    # no vault id is that; unknown, not a crash
        if vault_id not in self.loaded:
            record = self._state._read_vault(vault_id)
            if record is None:
                return None
            self.loaded[vault_id] = record
            self._original[vault_id] = _canonical(record)
        return self.loaded[vault_id]

    def get(self, vault_id, default=None):
        record = self._load(vault_id)
        return default if record is None else record

    def __contains__(self, vault_id):
        return self._load(vault_id) is not None

    def __getitem__(self, vault_id):
        record = self._load(vault_id)
        if record is None:
            raise KeyError(vault_id)
        return record

    def __setitem__(self, vault_id, record):
        if not isinstance(vault_id, str) \
                or not 1 <= len(vault_id) <= _MAX_ID_CHARS \
                or not isinstance(record, dict):
            raise GuardError("vault id or record outside the store's shape")
        self.loaded[vault_id] = record

    def items(self):
        # Every vault: snapshot and tests only.  No act calls this;
        # the global questions an act asks are index markers.
        for vault_id, record in self._state._all_vaults().items():
            if vault_id not in self.loaded:
                self.loaded[vault_id] = record
                self._original[vault_id] = _canonical(record)
        return list(self.loaded.items())

    def values(self):
        return [record for _, record in self.items()]

    def changed(self):
        return {vault_id: record for vault_id, record in self.loaded.items()
                if self._original.get(vault_id) != _canonical(record)}


class _LazyDecisions:
    def __init__(self, state):
        self._state, self.new = state, {}

    def __contains__(self, digest):
        if digest in self.new:
            return True
        return isinstance(digest, str) \
            and 1 <= len(digest) <= _MAX_ID_CHARS \
            and self._state._read_decision(digest) is not None

    def __setitem__(self, digest, decision):
        if not isinstance(digest, str) \
                or not 1 <= len(digest) <= _MAX_ID_CHARS:
            raise GuardError("decision digest outside the store's shape")
        self.new[digest] = decision


class _NewRefusals:
    """Refusals of this act only; the ledger is read at commit, if any."""

    def __init__(self):
        self.new = []

    def append(self, refusal):
        self.new.append(refusal)


class _Payload(dict):
    """What an act sees: lazy vaults/decisions/refusals, and markers."""

    def __init__(self, state):
        self._state = state
        super().__init__(vaults=_LazyVaults(state),
                         decisions=_LazyDecisions(state),
                         refusals=_NewRefusals())

    def index_owner(self, kind, key):
        """The vault holding one global claim, or None; no scan.

        Vaults this act already touched answer first, so a claim
        created earlier in the same transaction is seen; then the
        one marker file the key hashes to.
        """
        for vault_id, record in self["vaults"].loaded.items():
            if any(k == kind and v == key
                   for k, v, _ in _record_indexes(vault_id, record)):
                return vault_id
        return self._state._read_index(kind, key)


class _State:
    """One guard's durable memory; the evidence-burn discipline."""

    _FORMAT = "satd-guard-state"
    _SUBDIRS = ("vaults", "decisions", "refusals", "index", "pins")

    def _init_paths(self, path, guard_id):
        self._path = Path(path)
        self._guard_id = guard_id
        self._store = self._path.with_name(self._path.name + ".store")
        self._pin_hashes = {}
        self._shard_cache = {}
        self._bypass_pins = False
        # The pinned-file count of the last manifest this process
        # audited or committed, with that manifest's identity.  A
        # head signed per act (head_custody.py) needs the count
        # without re-auditing the whole store per act; the count is
        # trusted only while generation and pins are exactly the
        # ones it was counted under, and any other manifest -- a
        # second process, a journal replay -- is re-audited whole.
        self._known_manifest = None   # (generation, pins, files)

    def __init__(self, path, guard_id, external_head=None):
        # ``external_head`` arrives signature-verified against the
        # pinned guard set (GuardNode); this class holds no key.
        self._init_paths(path, guard_id)
        if self._path.is_symlink() or self._store.is_symlink():
            raise GuardError("symlink at guard state path")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._locked():
            self._finish_restore()    # an interrupted restore, whole
            if not self._path.exists():
                if external_head is not None:
                    raise GuardError(
                        "an externally pinned head stands with no "
                        "guard state; this guard had witnessed "
                        "memory and it is gone -- restore the backup "
                        "that meets the head, never a fresh amnesia")
                if self._store.exists():
                    raise GuardError(
                        f"guard store {self._store} exists with no "
                        "manifest; refusing to guess whose memory it is")
                if self._read_watermark() is not None:
                    raise GuardError(
                        "a watermark stands with no guard state; this "
                        "guard had memory and it is gone -- restore "
                        "the backup that meets the watermark, never "
                        "a fresh amnesia")
                self._make_dirs(self._store)
                self._write_watermark(0, self._genesis_head())
                self._write_manifest(0, self._genesis_head(),
                                     {"vaults": 0, "decisions": 0,
                                      "index": 0}, {})
            generation, head, counts, pins = self._open()
            # Opening is the whole-store audit, fail-closed: every
            # pin, before this guard signs anything.  Acts after it
            # verify only what they touch.
            pinned = self._verify_pins(self._store, pins, counts)
            self._known_manifest = (generation, dict(pins), len(pinned))
            if external_head is not None:
                self._check_external_head(external_head, generation,
                                          head, counts, pins,
                                          len(pinned))

    def _check_external_head(self, statement, generation, head,
                             counts, pins, files):
        """The audited store against the signed head, exact or refused."""
        if generation < statement["generation"]:
            raise GuardError(
                f"guard state stands at generation {generation} "
                f"behind the externally pinned head at "
                f"{statement['generation']}; manifest, store and "
                "watermark were rolled back together -- refusing to "
                "sign from forgotten acts")
        if generation > statement["generation"]:
            raise GuardError(
                f"guard state stands at generation {generation} past "
                f"the externally pinned head at "
                f"{statement['generation']}; the head is stale or "
                "these acts were never witnessed, and a head cannot "
                "prove ancestry -- re-export deliberately, never a "
                "silent advance")
        if _manifest_digest(self._guard_id, generation, head, counts,
                            pins) != statement["manifest_digest"] \
                or files != statement["files"]:
            same = "the same generation and act-chain head" \
                if head == statement["head"] else "the same generation"
            raise GuardError(
                f"guard store was consistently rewritten under {same} "
                "the externally pinned head witnessed; files, pins "
                "and manifest agree with each other and not with the "
                "signed head -- refusing the rewritten memory whole")

    def audited_manifest(self):
        """(generation, head, counts, pins, files), every pin verified.

        The only fields an external head may sign: signing an
        unaudited manifest would bless whatever the disk claimed.
        """
        with self._locked():
            generation, head, counts, pins = self._open()
            pinned = self._verify_pins(self._store, pins, counts)
            self._known_manifest = (generation, dict(pins), len(pinned))
            return generation, head, counts, pins, len(pinned)

    def _pinned_files(self, generation, counts, pins):
        """Pinned-file count for this manifest; audit if not known.

        The cheap path is exact, not cached trust: the count was
        taken by a whole-store audit or carried through this
        process's own commits, and it is reused only under the
        identical generation and pin hashes.
        """
        known = self._known_manifest
        if known is not None and known[0] == generation \
                and known[1] == pins:
            return known[2]
        files = len(self._verify_pins(self._store, pins, counts))
        self._known_manifest = (generation, dict(pins), files)
        return files

    # -- files ----------------------------------------------------------
    def _locked(self):
        lock_path = self._path.with_name(self._path.name + ".lock")
        if lock_path.is_symlink():
            raise GuardError("symlink at guard state lock path")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)

        class _Lock:
            def __enter__(_self):
                fcntl.flock(fd, fcntl.LOCK_EX)
                return _self

            def __exit__(_self, *exc):
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                return False
        return _Lock()

    @staticmethod
    def _make_dirs(root):
        for sub in ("",) + _State._SUBDIRS:
            directory = root / sub if sub else root
            if directory.is_symlink():
                raise GuardError(f"symlink in guard store: {directory}")
            directory.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _fsync_dir(directory):
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _blob(self, body):
        return _canonical({**body, "sha256":
                           hashlib.sha256(_canonical(body)).hexdigest()})

    def _write_file(self, path, blob):
        if path.is_symlink() or path.parent.is_symlink():
            raise GuardError(f"symlink in guard store: {path}")
        tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, blob)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)

    def _read_raw(self, path, what, ceiling=MAX_STATE_BYTES):
        """Exact bytes, or None; ceiling judged before the read."""
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return None
        if not os.path.isfile(path) or os.path.islink(path):
            raise GuardError(f"symlink or non-file in guard store: {path}")
        if info.st_size > ceiling:
            raise GuardError(
                f"{what} exceeds {ceiling} bytes; refusing to read it")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            raw = os.read(fd, ceiling + 1)
        finally:
            os.close(fd)
        if len(raw) > ceiling:
            raise GuardError(
                f"{what} exceeds {ceiling} bytes; refusing to read it")
        return raw

    def _read_file(self, path, what, ceiling=MAX_STATE_BYTES,
                   expected_sha256=None):
        """One checksummed envelope, or None.

        Order is the ceiling, then the pin, then JSON: a hostile
        file is refused by its size or its hash, never parsed first
        (a 100,000-deep plant costs one hash, not a parser).
        """
        raw = self._read_raw(path, what, ceiling)
        if raw is None:
            return None
        if expected_sha256 is not None and hashlib.sha256(
                raw).hexdigest() != expected_sha256:
            raise GuardError(
                f"{what} does not meet its pin; the file was edited, "
                "truncated, swapped or rolled back since the "
                "manifest pinned it -- refusing to sign from it")
        try:
            record = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
        except (ValueError, RecursionError) as exc:
            # RecursionError: 100,000-deep JSON used to escape as a
            # crash, not the named unreadable-state refusal.
            raise GuardError(f"unreadable {what}: {exc}") from exc
        if not isinstance(record, dict) \
                or not isinstance(record.get("sha256"), str):
            raise GuardError(f"malformed {what} envelope")
        body = {k: v for k, v in record.items() if k != "sha256"}
        if hashlib.sha256(_canonical(body)).hexdigest() != record["sha256"]:
            raise GuardError(
                f"{what} checksum mismatch; refusing to sign from "
                "edited memory")
        return body

    def _envelope(self, body, what, fields, **pinned):
        if body is None:
            return None
        if set(body) != fields or body.get("guard_id") != self._guard_id \
                or any(body.get(k) != v for k, v in pinned.items()):
            raise GuardError(f"malformed {what} envelope")
        return body

    # -- per-file pins, watermark -----------------------------------------
    def _pin_shard_blob(self, shard, files):
        return self._blob({"format": "satd-guard-pins", "version": 1,
                           "guard_id": self._guard_id, "shard": shard,
                           "files": files})

    def _shard_files(self, store, shard, pin_hashes):
        """One shard's pins, verified against the manifest's hash."""
        expected = pin_hashes.get(shard)
        if expected is None:
            return {}
        key = (str(store), shard, expected)
        if key not in self._shard_cache:
            body = self._envelope(
                self._read_file(store / "pins" / f"{shard}.json",
                                "guard pin shard",
                                expected_sha256=expected),
                "guard pin shard",
                {"format", "version", "guard_id", "shard", "files"},
                format="satd-guard-pins", version=1, shard=shard)
            if body is None:
                raise GuardError(
                    f"guard pin shard {shard} is gone; a file was "
                    "deleted or planted -- refusing the store whole")
            files = body["files"]
            if not isinstance(files, dict) or not files or not all(
                    _valid_pin_path(rel) and _pin_shard(rel) == shard
                    and _is_hex64(digest)
                    for rel, digest in files.items()):
                raise GuardError("malformed guard pin shard")
            self._shard_cache[key] = files
        return self._shard_cache[key]

    def _pin_for(self, relative, store=None, pin_hashes=None):
        store = self._store if store is None else store
        pin_hashes = self._pin_hashes if pin_hashes is None else pin_hashes
        return self._shard_files(
            store, _pin_shard(relative), pin_hashes).get(relative)

    def _read_pinned(self, store, relative, what):
        """One state file against its pin, or None if never pinned.

        A file where no pin stands is a plant, a pin where no file
        stands is a deletion; both are named, neither is merged.
        Only journal apply bypasses this, for the files the journal
        itself is writing, whose resulting pins the journal carries.
        """
        path = store / relative
        if self._bypass_pins:
            return self._read_file(path, what)
        expected = self._pin_for(relative, store)
        if expected is None:
            if path.exists() or path.is_symlink():
                raise GuardError(
                    f"unpinned {what} at {relative}; a file was "
                    "deleted or planted since the manifest pinned "
                    "this store -- refusing it, never merging it")
            return None
        body = self._read_file(path, what, expected_sha256=expected)
        if body is None:
            raise GuardError(
                f"pinned {what} at {relative} is gone; a file was "
                "deleted or planted -- refusing to sign from the gap")
        return body

    @staticmethod
    def _count_entries(directories):
        """Entries across directories, early-stopped past the ceiling.

        Counting is the refusal: a store planted with files past
        ``MAX_STORE_FILES`` costs directory entries, never a sort,
        a hash or a parser per file.
        """
        total = 0
        for directory in directories:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if entry.name.startswith("."):
                        continue
                    total += 1
                    if total > MAX_STORE_FILES + PIN_SHARDS + 8:
                        raise GuardError(
                            f"guard store holds more than "
                            f"{MAX_STORE_FILES} files, the declared "
                            "ceiling; refusing it by count, never "
                            "auditing an unbounded store")
        return total

    def _store_files(self, store):
        """Every state file on disk, store-relative; plants named."""
        found = []
        for sub in ("vaults", "decisions", "index", "refusals"):
            directory = store / sub
            if directory.is_symlink() or not directory.is_dir():
                raise GuardError(f"guard store directory is gone: {sub}")
            for name in sorted(os.listdir(directory)):
                if name.startswith("."):
                    continue    # an atomic write's temporary
                if not _valid_pin_path(f"{sub}/{name}"):
                    raise GuardError(
                        f"unexpected file in guard store: {sub}/{name}")
                found.append(f"{sub}/{name}")
        for name in sorted(os.listdir(store)):
            if name.startswith(".") or name in self._SUBDIRS:
                continue
            if name == "migrated.json":
                found.append(name)
            elif name != "journal.json":
                raise GuardError(f"unexpected file in guard store: {name}")
        return found

    def _verify_pins(self, store, pin_hashes, counts=None):
        """Every pin against every file, whole; the open-time audit."""
        if (store / "pins").is_symlink() \
                or not (store / "pins").is_dir():
            raise GuardError("guard pin directory is gone")
        for sub in ("vaults", "decisions", "index", "refusals"):
            if (store / sub).is_symlink() or not (store / sub).is_dir():
                raise GuardError(f"guard store directory is gone: {sub}")
        self._count_entries([store / sub for sub in
                             ("vaults", "decisions", "index",
                              "refusals", "pins")] + [store])
        on_disk = {name[:-5] for name in os.listdir(store / "pins")
                   if not name.startswith(".")}
        if on_disk != set(pin_hashes) or any(
                not (store / "pins" / f"{shard}.json").is_file()
                for shard in on_disk):
            raise GuardError(
                "guard pin shards do not meet the manifest; a file "
                "was deleted or planted -- refusing the store whole")
        pinned = {}
        for shard in sorted(pin_hashes):
            pinned.update(self._shard_files(store, shard, pin_hashes))
            if len(pinned) > MAX_STORE_FILES:
                raise GuardError(
                    f"guard pins name more than {MAX_STORE_FILES} "
                    "files, the declared ceiling; refusing the "
                    "store whole")
        actual = set(self._store_files(store))
        if actual != set(pinned):
            gone = sorted(set(pinned) - actual)
            planted = sorted(actual - set(pinned))
            raise GuardError(
                f"guard store does not meet its pins ({len(gone)} "
                f"pinned files gone{': ' + gone[0] if gone else ''}, "
                f"{len(planted)} unpinned"
                f"{': ' + planted[0] if planted else ''}); a file was "
                "deleted or planted -- named, never merged or "
                "signed over")
        if counts is not None:
            held = {sub: sum(rel.startswith(sub + "/") for rel in pinned)
                    for sub in ("vaults", "decisions", "index")}
            if held != counts:
                raise GuardError(
                    f"guard pins hold {held} where the manifest pins "
                    f"{counts}; refusing a store that disagrees with "
                    "itself")
        for relative, expected in sorted(pinned.items()):
            raw = self._read_raw(store / relative, "guard state file")
            if raw is None or hashlib.sha256(raw).hexdigest() != expected:
                raise GuardError(
                    f"guard state file {relative} does not meet its "
                    "pin; it was edited, truncated, swapped or "
                    "rolled back -- refusing the store whole")
        return pinned

    def _write_pin_shards(self, store, shards):
        """Resulting shard files; None empties a shard.  Idempotent."""
        for shard, files in shards.items():
            path = store / "pins" / f"{shard}.json"
            if files is None:
                if path.exists() and not path.is_symlink():
                    os.unlink(path)
                continue
            self._write_file(path, self._pin_shard_blob(shard, files))
        if shards:
            self._fsync_dir(store / "pins")

    def _pins_from_disk(self, store, counts=None):
        """Trust-on-first-use pins for pre-pin state, checksums first.

        Nothing earlier pinned these files, so the upgrade pins
        what stands at that open -- but only files that pass their
        own checksum, and only a store that meets its manifest's
        counts; corruption is refused, never pinned into trust.
        """
        shards = {}
        files = self._store_files(store)
        if counts is not None:
            held = {sub: sum(rel.startswith(sub + "/") for rel in files)
                    for sub in ("vaults", "decisions", "index")}
            if held != counts:
                raise GuardError(
                    f"pre-pin guard store holds {held} where its "
                    f"manifest pins {counts}; refusing to pin a "
                    "store that already disagrees with itself")
        for relative in files:
            self._read_file(store / relative, "guard state file")
            raw = self._read_raw(store / relative, "guard state file")
            shards.setdefault(_pin_shard(relative), {})[relative] = \
                hashlib.sha256(raw).hexdigest()
        self._write_pin_shards(store, shards)
        return {shard: hashlib.sha256(
                    self._pin_shard_blob(shard, held)).hexdigest()
                for shard, held in shards.items()}

    def _updated_pins(self, pin_hashes, deltas):
        """(touched shards, resulting manifest hashes) for one act.

        ``deltas`` maps a store-relative path to its new bytes'
        hash, or None where the act removes the file.  Only touched
        shards are read or rewritten.  The third value is the exact
        pinned-file count change, judged against the shards
        themselves, so a per-act head never guesses the count.
        """
        touched, resulting, moved = {}, dict(pin_hashes), 0
        for shard in {_pin_shard(rel) for rel in deltas}:
            files = dict(self._shard_files(self._store, shard, pin_hashes))
            for relative, digest in deltas.items():
                if _pin_shard(relative) != shard:
                    continue
                if digest is None:
                    moved -= relative in files
                    files.pop(relative, None)
                else:
                    moved += relative not in files
                    files[relative] = digest
            touched[shard] = files or None
            if files:
                blob = self._pin_shard_blob(shard, files)
                if len(blob) > MAX_STATE_BYTES:
                    raise GuardError(
                        "guard pin shard past its ceiling; refusing "
                        "to write memory no loader would read back")
                resulting[shard] = hashlib.sha256(blob).hexdigest()
            else:
                resulting.pop(shard, None)
        return touched, resulting, moved

    def _watermark_path(self):
        return self._path.with_name(self._path.name + ".watermark.json")

    def _read_watermark(self):
        body = self._envelope(
            self._read_file(self._watermark_path(), "guard watermark"),
            "guard watermark",
            {"format", "version", "guard_id", "generation", "head"},
            format="satd-guard-watermark", version=1)
        if body is not None and (not _is_int(body["generation"])
                                 or body["generation"] < 0
                                 or not _is_hex64(body["head"])):
            raise GuardError("malformed guard watermark")
        return body

    def _write_watermark(self, generation, head):
        self._write_file(self._watermark_path(), self._blob(
            {"format": "satd-guard-watermark", "version": 1,
             "guard_id": self._guard_id, "generation": generation,
             "head": head}))
        self._fsync_dir(self._path.parent)

    def _check_watermark(self, generation, head, create=False):
        """The newest commit this disk witnessed, or a named refusal.

        Behind the manifest is the crash window inside a commit and
        advances; ahead of it, or beside it with another head, is a
        rollback or a divergent history, refused whole.  Missing
        beside pinned state is refused too: re-witnessing in
        silence is exactly the ambiguity a deletion wants.
        """
        mark = self._read_watermark()
        if mark is None:
            if not create:
                raise GuardError(
                    "guard watermark is gone beside pinned state; "
                    "refusing to re-witness memory in silence -- "
                    "restore a backup against an externally pinned "
                    "head, or move the state aside deliberately")
            self._write_watermark(generation, head)
        elif mark["generation"] > generation or (
                mark["generation"] == generation
                and mark["head"] != head):
            raise GuardError(
                f"guard state stands at generation {generation} "
                f"where its watermark witnessed "
                f"{mark['generation']}; manifest and store were "
                "rolled back or diverged -- refusing to sign from "
                "forgotten acts")
        elif mark["generation"] < generation:
            self._write_watermark(generation, head)

    # -- manifest, journal, migration ------------------------------------
    def _genesis_head(self):
        return hashlib.sha256(
            f"SATD-GUARD-HEAD-v1\x00{self._guard_id}\x00genesis"
            .encode()).hexdigest()

    @staticmethod
    def _valid_counts(counts):
        return isinstance(counts, dict) and set(counts) == {
            "vaults", "decisions", "index"} and all(
            _is_int(n) and n >= 0 for n in counts.values())

    def _counts_on_disk(self, root=None):
        root = root or self._store
        return {sub: len([n for n in os.listdir(root / sub)
                          if n.endswith(".json") and not n.startswith(".")])
                for sub in ("vaults", "decisions", "index")}

    @staticmethod
    def _valid_pin_hashes(pins):
        return isinstance(pins, dict) and len(pins) <= PIN_SHARDS \
            and all(isinstance(shard, str) and len(shard) == 3
                    and shard.isdigit() and int(shard) < PIN_SHARDS
                    and f"{int(shard):03d}" == shard and _is_hex64(digest)
                    for shard, digest in pins.items())

    def _write_manifest(self, generation, head, counts, pins):
        self._write_file(self._path, self._blob(
            {"format": self._FORMAT, "version": 4,
             "guard_id": self._guard_id, "generation": generation,
             "head": head, "counts": counts, "pins": pins}))
        self._fsync_dir(self._path.parent)

    def _open(self):
        """(generation, head, counts, pins); journal first, then trust.

        A v2 manifest (per-vault, before counts and the act chain)
        and a v3 one (counts and chain, before per-file pins)
        upgrade trust-on-first-use, named, once: counts and pins
        are what is on disk at that open, because nothing earlier
        pinned them, files that fail their own checksum or a store
        that misses its counts are refused rather than pinned, and
        every later act is chained, counted and pinned, so the
        window is the upgrade, not the future.  This is the cheap
        open every act pays -- manifest, journal, watermark; the
        whole-store pin audit is construction, snapshot, compact
        and backup, and an act verifies the files it touches.
        """
        self._shard_cache = {}
        body = self._read_file(self._path, "guard state")
        if body is None:
            raise GuardError("guard state manifest is gone")
        if body.get("version") == 1:
            self._migrate(body)
            body = self._read_file(self._path, "guard state")
        version = body.get("version")
        if version == 2:
            self._envelope(body, "guard state",
                           {"format", "version", "guard_id", "generation"},
                           format=self._FORMAT, version=2)
            head = counts = pins = None
        elif version in (3, 4):
            fields = {"format", "version", "guard_id", "generation",
                      "head", "counts"} | ({"pins"} if version == 4
                                           else set())
            self._envelope(body, "guard state", fields,
                           format=self._FORMAT, version=version)
            head, counts = body["head"], body["counts"]
            pins = body.get("pins")
            if not _is_hex64(head) or not self._valid_counts(counts) \
                    or (pins is not None
                        and not self._valid_pin_hashes(pins)):
                raise GuardError("malformed guard state head or counts")
        else:
            raise GuardError("malformed guard state envelope")
        if not _is_int(body["generation"]) or body["generation"] < 0:
            raise GuardError("malformed guard state generation")
        if not self._store.is_dir() or self._store.is_symlink():
            raise GuardError(
                f"guard store {self._store} is gone; the manifest "
                "alone is not memory")
        self._make_dirs(self._store)
        generation = body["generation"]
        journal = self._read_file(self._store / "journal.json",
                                  "guard journal", MAX_JOURNAL_BYTES)
        if journal is not None:
            generation, head, counts, pins = self._replay(
                journal, version, generation, head, counts, pins)
        else:
            if head is None:
                head, counts = self._upgraded(generation)
            if pins is None:    # the one named trust-on-first-use
                pins = self._pins_from_disk(self._store, counts)
                self._write_manifest(generation, head, counts, pins)
                self._check_watermark(generation, head, create=True)
            else:
                self._check_watermark(generation, head)
        self._pin_hashes = pins
        return generation, head, counts, pins

    def _replay(self, journal, version, generation, head, counts, pins):
        """A journal a crash left, applied whole before anything reads."""
        shapes = {
            2: {"format", "version", "guard_id", "generation", "vaults",
                "decisions", "refusals", "index"},
            3: {"format", "version", "guard_id", "generation", "vaults",
                "decisions", "refusal_ledger", "index", "head", "counts"},
            4: {"format", "version", "guard_id", "generation", "vaults",
                "decisions", "refusal_ledger", "index", "head", "counts",
                "pin_shards", "pins"}}
        journal_version = journal.get("version")
        if journal_version not in shapes or journal_version < version \
                or (journal_version == 4) != (version == 4):
            raise GuardError(
                "a journal of another state version beside this "
                "manifest; refusing a downgrade no act of this "
                "guard wrote")
        self._envelope(journal, "guard journal", shapes[journal_version],
                       format="satd-guard-journal",
                       version=journal_version)
        if journal_version >= 3 and (
                not _is_hex64(journal["head"])
                or not self._valid_counts(journal["counts"])):
            raise GuardError("malformed guard journal head")
        if journal_version == 4 and (
                not self._valid_pin_hashes(journal["pins"])
                or not isinstance(journal["pin_shards"], dict)
                or not all(shard in
                           {f"{n:03d}" for n in range(PIN_SHARDS)}
                           and (files is None or (
                               isinstance(files, dict) and files and all(
                                   _valid_pin_path(rel)
                                   and _pin_shard(rel) == shard
                                   and _is_hex64(digest)
                                   for rel, digest in files.items())))
                           for shard, files
                           in journal["pin_shards"].items())):
            raise GuardError("malformed guard journal pins")
        if journal["generation"] not in (generation, generation + 1):
            raise GuardError(
                "guard journal generation does not meet the "
                "manifest; refusing to guess which act it was")
        self._apply(journal, self._store)
        generation = journal["generation"]
        if journal_version >= 3:
            head, counts = journal["head"], journal["counts"]
        if journal_version == 4:
            pins = journal["pins"]
        if head is None:
            head, counts = self._upgraded(generation)
        upgraded = pins is None
        if upgraded:
            pins = self._pins_from_disk(self._store, counts)
        self._write_manifest(generation, head, counts, pins)
        self._check_watermark(generation, head, create=upgraded)
        os.unlink(self._store / "journal.json")
        self._fsync_dir(self._store)
        return generation, head, counts, pins

    def _upgraded(self, generation):
        counts = self._counts_on_disk()
        return hashlib.sha256(
            b"SATD-GUARD-HEAD-v1\x00upgraded\x00"
            + _canonical({"guard_id": self._guard_id,
                          "generation": generation,
                          "counts": counts})).hexdigest(), counts

    def _migrate(self, body):
        """v1 single file to per-vault store, whole or not at all.

        Built beside the store and renamed in, the v1 file untouched
        until the v3 manifest replaces it last; a crash between the
        rename and the manifest is finished on the next open when the
        store's marker hashes to the v1 file still on disk, and is a
        named refusal, v1 intact, when it does not.
        """
        self._envelope(body, "guard state",
                       {"format", "version", "guard_id", "generation",
                        "payload"}, format=self._FORMAT, version=1)
        payload = body["payload"]
        if not isinstance(payload, dict) \
                or set(payload) != {"vaults", "decisions", "refusals"} \
                or not isinstance(payload["vaults"], dict) \
                or not isinstance(payload["decisions"], dict) \
                or not isinstance(payload["refusals"], list) \
                or not _is_int(body["generation"]) or body["generation"] < 0:
            raise GuardError("malformed guard state envelope")
        source = hashlib.sha256(_canonical(body)).hexdigest()
        head = hashlib.sha256(
            b"SATD-GUARD-HEAD-v1\x00migrated\x00"
            + source.encode()).hexdigest()
        index = [list(entry)
                 for vault_id, record in payload["vaults"].items()
                 for entry in _record_indexes(vault_id, record)] \
            if all(isinstance(r, dict)
                   for r in payload["vaults"].values()) else []
        counts = {"vaults": len(payload["vaults"]),
                  "decisions": len(payload["decisions"]),
                  "index": len({(k, v) for k, v, _ in index})}
        if self._store.exists():
            marker = self._read_file(self._store / "migrated.json",
                                     "guard migration marker")
            if marker is None or marker.get("source_sha256") != source \
                    or marker.get("guard_id") != self._guard_id:
                raise GuardError(
                    f"guard store {self._store} stands beside a v1 "
                    "state it did not migrate; the v1 file is intact "
                    "and nothing was merged -- move the store aside "
                    "to migrate")
            # Finished after a crash: shards the migration wrote
            # are trusted as they stand (the open-time audit judges
            # the files against them); a store an older version
            # migrated has none, and pins trust-on-first-use like
            # any pre-pin state.
            self._make_dirs(self._store)
            shards = [name for name in os.listdir(self._store / "pins")
                      if not name.startswith(".")]
            pins = {name[:-5]: hashlib.sha256(self._read_raw(
                        self._store / "pins" / name,
                        "guard pin shard")).hexdigest()
                    for name in shards} if shards else \
                self._pins_from_disk(self._store, counts)
            if not self._valid_pin_hashes(pins):
                raise GuardError("malformed guard pin shards")
            self._write_manifest(body["generation"], head, counts, pins)
            self._check_watermark(body["generation"], head, create=True)
            return
        for vault_id, record in payload["vaults"].items():
            if not 1 <= len(vault_id) <= _MAX_ID_CHARS \
                    or not isinstance(record, dict):
                raise GuardError(
                    "v1 vault outside the store's shape; not migrated, "
                    "the v1 file is intact")
        if not all(1 <= len(d) <= _MAX_ID_CHARS
                   for d in payload["decisions"]):
            raise GuardError(
                "v1 decision outside the store's shape; not migrated, "
                "the v1 file is intact")
        ledger = _ledger_new(self._guard_id)
        for refusal in payload["refusals"]:
            _ledger_add(ledger, refusal)
        changes = {"generation": body["generation"],
                   "vaults": payload["vaults"],
                   "decisions": payload["decisions"],
                   "refusal_ledger": ledger if ledger["total"] else None,
                   "index": index}
        staging = self._store.with_name(
            f"{self._store.name}.migrating.{os.getpid()}")
        if staging.exists() or staging.is_symlink():
            raise GuardError(f"migration staging {staging} already exists")
        self._make_dirs(staging)
        try:
            self._apply(changes, staging)
            self._write_file(staging / "migrated.json", self._blob(
                {"format": "satd-guard-migrated", "version": 2,
                 "guard_id": self._guard_id, "source_sha256": source,
                 "generation": body["generation"]}))
            pins = self._pins_from_disk(staging, counts)
            self._fsync_dir(staging)
            os.replace(staging, self._store)
        except BaseException:
            for directory, _, names in os.walk(staging, topdown=False):
                for name in names:
                    os.unlink(Path(directory) / name)
                os.rmdir(directory)
            raise
        self._fsync_dir(self._path.parent)
        self._write_manifest(body["generation"], head, counts, pins)
        self._check_watermark(body["generation"], head, create=True)

    # -- records ----------------------------------------------------------
    def _vault_blob(self, vault_id, record):
        return self._blob({"format": "satd-guard-vault", "version": 2,
                           "guard_id": self._guard_id,
                           "vault_id": vault_id, "record": record})

    def _decision_blob(self, digest, decision):
        return self._blob({"format": "satd-guard-decision", "version": 2,
                           "guard_id": self._guard_id, "digest": digest,
                           "decision": decision})

    def _index_blob(self, kind, key, vault_id):
        return self._blob({"format": "satd-guard-index", "version": 2,
                           "guard_id": self._guard_id, "kind": kind,
                           "key": key, "vault_id": vault_id})

    def _read_vault(self, vault_id, root=None):
        root = root or self._store
        body = self._envelope(
            self._read_pinned(
                root, "vaults/" + _store_name("vault", vault_id),
                "guard vault state"),
            "guard vault state",
            {"format", "version", "guard_id", "vault_id", "record"},
            format="satd-guard-vault", version=2, vault_id=vault_id)
        if body is not None and not isinstance(body["record"], dict):
            raise GuardError("malformed guard vault record")
        return None if body is None else body["record"]

    def _read_decision(self, digest):
        body = self._envelope(
            self._read_pinned(
                self._store, "decisions/" + _store_name("decision", digest),
                "guard decision"),
            "guard decision",
            {"format", "version", "guard_id", "digest", "decision"},
            format="satd-guard-decision", version=2, digest=digest)
        return None if body is None else body["decision"]

    def _read_index(self, kind, key, root=None):
        root = root or self._store
        body = self._envelope(
            self._read_pinned(
                root, "index/" + _store_name(f"index:{kind}", key),
                "guard index marker"),
            "guard index marker",
            {"format", "version", "guard_id", "kind", "key", "vault_id"},
            format="satd-guard-index", version=2, kind=kind, key=key)
        return None if body is None else body["vault_id"]

    # -- refusal ledger, legacy segments ----------------------------------
    def _segments(self, root):
        """Legacy refusal segments by generation; ledger is not one."""
        found = []
        for name in sorted(os.listdir(root / "refusals")):
            if name.startswith(".") or name == "ledger.json":
                continue
            stem = name[:-5] if name.endswith(".json") else ""
            if not stem.isdigit() or name != f"{int(stem):020d}.json":
                raise GuardError(
                    f"unexpected file in guard refusals: {name}")
            found.append((int(stem), name))
        return found

    def _load_ledger(self, root=None):
        """The ledger, legacy segments absorbed in memory if need be.

        No ledger and segments present is a pre-ledger store: the
        segments are counted into a ledger whose ``absorbed_through``
        names the last of them, and whoever writes that ledger may
        then delete them -- a crash between the write and the
        deletions, or inside them, leaves segments the ledger
        already names, ignored and removed next time, never counted
        twice.  A segment *past* ``absorbed_through`` beside a ledger
        is no act of this guard (new refusals go to the ledger), so
        it is a named refusal, not a merge.
        """
        root = root or self._store
        ledger = self._envelope(
            self._read_pinned(root, "refusals/ledger.json",
                              "guard refusal ledger"),
            "guard refusal ledger",
            {"format", "version", "guard_id", "absorbed_through",
             "total", "buckets", "overflow"},
            format="satd-guard-refusal-ledger", version=1)
        segments = self._segments(root)
        if ledger is not None:
            _validate_ledger(ledger)
            past = [n for g, n in segments
                    if g > ledger["absorbed_through"]]
            if past:
                raise GuardError(
                    f"refusal segment {past[0]} stands past the "
                    "ledger that replaced segments; refusing to "
                    "guess which memory is the guard's")
            return ledger
        ledger = _ledger_new(
            self._guard_id, max((g for g, _ in segments), default=0))
        for generation, name in segments:
            body = self._envelope(
                self._read_pinned(root, f"refusals/{name}",
                                  "guard refusal segment"),
                "guard refusal segment",
                {"format", "version", "guard_id", "generation",
                 "refusals"},
                format="satd-guard-refusals", version=2,
                generation=generation)
            if not isinstance(body["refusals"], list):
                raise GuardError("a refusal segment stands out of order")
            for refusal in body["refusals"]:
                _ledger_add(ledger, refusal)
        return ledger

    def _remove_absorbed_segments(self, root, through):
        removed = 0
        for generation, name in self._segments(root):
            if generation <= through:
                os.unlink(root / "refusals" / name)
                removed += 1
        return removed

    def _apply(self, changes, root):
        """Idempotent: the same journal applied twice is one act.

        Pins are bypassed inside, for exactly the files this journal
        writes: mid-apply they meet neither the old pins nor the new
        ones the journal carries, and the journal's own content is
        what each existing file is judged against.  The resulting
        shards land last, the manifest after them.
        """
        was = self._bypass_pins
        self._bypass_pins = True
        try:
            self._apply_files(changes, root)
        finally:
            self._bypass_pins = was
        if changes.get("pin_shards"):
            self._write_pin_shards(root, changes["pin_shards"])

    def _apply_files(self, changes, root):
        touched = set()
        for vault_id, record in changes["vaults"].items():
            blob = self._vault_blob(vault_id, record)
            if len(blob) > MAX_STATE_BYTES:
                raise GuardError(
                    f"guard vault state would exceed {MAX_STATE_BYTES} "
                    "bytes; refusing to write memory no loader would "
                    "read back")
            self._write_file(root / "vaults" / _store_name("vault", vault_id),
                             blob)
            touched.add("vaults")
        for digest, decision in changes["decisions"].items():
            path = root / "decisions" / _store_name("decision", digest)
            if path.exists() or path.is_symlink():
                body = self._envelope(
                    self._read_file(path, "guard decision"),
                    "guard decision",
                    {"format", "version", "guard_id", "digest", "decision"},
                    format="satd-guard-decision", version=2, digest=digest)
                if body["decision"] != decision:
                    raise GuardError("a burned decision was restated")
                continue
            self._write_file(path, self._decision_blob(digest, decision))
            touched.add("decisions")
        for kind, key, vault_id in changes["index"]:
            owner = self._read_index(kind, key, root)
            if owner is not None:
                if owner != vault_id:
                    raise GuardError(
                        f"guard {kind} claim already held by another "
                        "vault; refusing to store it twice")
                continue
            self._write_file(
                root / "index" / _store_name(f"index:{kind}", key),
                self._index_blob(kind, key, vault_id))
            touched.add("index")
        if changes.get("refusal_ledger") is not None:
            # The whole resulting ledger, so applying twice is one
            # act; segments it names as absorbed go only after it is
            # durably in place.
            ledger = _validate_ledger(changes["refusal_ledger"])
            self._write_file(root / "refusals" / "ledger.json",
                             self._blob(ledger))
            self._fsync_dir(root / "refusals")
            self._remove_absorbed_segments(
                root, ledger["absorbed_through"])
            touched.add("refusals")
        if changes.get("refusals"):    # a v2 journal, replayed as written
            name = f"{changes['generation']:020d}.json"
            blob = self._blob({"format": "satd-guard-refusals", "version": 2,
                               "guard_id": self._guard_id,
                               "generation": changes["generation"],
                               "refusals": changes["refusals"]})
            if len(blob) > MAX_STATE_BYTES:
                raise GuardError(
                    f"guard refusal segment would exceed "
                    f"{MAX_STATE_BYTES} bytes; refusing to write it")
            path = root / "refusals" / name
            if path.exists() or path.is_symlink():
                body = self._read_file(path, "guard refusal segment")
                if body is None or body.get("refusals") != changes["refusals"]:
                    raise GuardError("a refusal segment was restated")
            else:
                self._write_file(path, blob)
            touched.add("refusals")
        for sub in touched:
            self._fsync_dir(root / sub)

    def _commit(self, generation, payload, prev_head, counts, pins,
                files=None):
        changed = payload["vaults"].changed()
        # Claims deduped and judged against each other, not only the
        # disk: two vaults changed in one act claiming one bundle
        # used to pass the disk check (neither marker existed yet),
        # reach the journal, and refuse in _apply -- a journal every
        # later open re-refused, the store unopenable for good.
        index, claimed = [], {}
        for vault_id, record in changed.items():
            for kind, key, owner in _record_indexes(vault_id, record):
                if (kind, key) in claimed:
                    if claimed[(kind, key)] != owner:
                        raise GuardError(
                            f"guard {kind} claim made by two vaults "
                            "in one act; refusing to store it twice")
                    continue
                claimed[(kind, key)] = owner
                index.append([kind, key, owner])
        # The ledger is read only by an act that refused: a corrupt
        # ledger stops refusal bookkeeping by name, never signing.
        ledger = None
        if payload["refusals"].new:
            ledger = self._load_ledger()
            for refusal in payload["refusals"].new:
                _ledger_add(ledger, refusal)
        # Pin deltas for exactly the files this act writes or
        # removes, judged against the pins, not mere existence: a
        # plant where a new vault would stand is named, never
        # counted as the vault it pretends to be.
        deltas, new_index = {}, 0
        for kind, key, vault_id in index:
            owner = self._read_index(kind, key)
            if owner is not None and owner != vault_id:
                raise GuardError(
                    f"guard {kind} claim already held by another "
                    "vault; refusing to store it twice")
            if owner is None:
                new_index += 1
                deltas["index/" + _store_name(f"index:{kind}", key)] = \
                    hashlib.sha256(
                        self._index_blob(kind, key, vault_id)).hexdigest()
        for digest, decision in payload["decisions"].new.items():
            if self._read_decision(digest) is not None:
                raise GuardError("a burned decision was restated")
            deltas["decisions/" + _store_name("decision", digest)] = \
                hashlib.sha256(
                    self._decision_blob(digest, decision)).hexdigest()
        new_vaults = 0
        for vault_id, record in changed.items():
            relative = "vaults/" + _store_name("vault", vault_id)
            if self._pin_for(relative) is None:
                if (self._store / relative).exists() \
                        or (self._store / relative).is_symlink():
                    raise GuardError(
                        f"unpinned guard vault state at {relative}; "
                        "a file was planted where this act would "
                        "write -- refusing it whole")
                new_vaults += 1
            deltas[relative] = hashlib.sha256(
                self._vault_blob(vault_id, record)).hexdigest()
        if ledger is not None:
            deltas["refusals/ledger.json"] = hashlib.sha256(
                self._blob(ledger)).hexdigest()
            for segment, name in self._segments(self._store):
                if segment <= ledger["absorbed_through"]:
                    deltas[f"refusals/{name}"] = None
        counts = {"vaults": counts["vaults"] + new_vaults,
                  "decisions": counts["decisions"]
                  + len(payload["decisions"].new),
                  "index": counts["index"] + new_index}
        if sum(counts.values()) + 2 > MAX_STORE_FILES:
            raise GuardError(
                f"guard act would pass {MAX_STORE_FILES} store "
                "files, the declared ceiling; refusing to write "
                "memory its own open would refuse")
        pin_shards, pins, moved = self._updated_pins(pins, deltas)
        changes = {"format": "satd-guard-journal", "version": 4,
                   "guard_id": self._guard_id, "generation": generation,
                   "vaults": changed,
                   "decisions": payload["decisions"].new,
                   "refusal_ledger": ledger, "index": index,
                   "counts": counts, "pin_shards": pin_shards,
                   "pins": pins}
        # The chain pins this act to every act before it, pins
        # included: two histories never share a head by accident,
        # and a head witnessed outside the disk witnesses the files.
        changes["head"] = hashlib.sha256(
            b"SATD-GUARD-HEAD-v1\x00" + prev_head.encode() + b"\x00"
            + _canonical(changes)).hexdigest()
        blob = self._blob(changes)
        # Every ceiling judged before the first byte moves, so a
        # refused commit leaves the last readable memory on disk.
        # Conflicts too, above: a journal that cannot apply must
        # never be written.
        if len(blob) > MAX_JOURNAL_BYTES:
            raise GuardError(
                f"guard act would exceed {MAX_JOURNAL_BYTES} journal "
                "bytes; refusing to write memory no loader would "
                "read back")
        for vault_id, record in changed.items():
            if len(self._vault_blob(vault_id, record)) > MAX_STATE_BYTES:
                raise GuardError(
                    f"guard vault state would exceed {MAX_STATE_BYTES} "
                    "bytes; refusing to write memory no loader would "
                    "read back")
        if ledger is not None \
                and len(self._blob(ledger)) > MAX_STATE_BYTES:
            raise GuardError(
                "guard refusal ledger past its own ceilings; "
                "refusing to write it")
        self._journal(changes, blob)
        if files is None:
            return None
        # The manifest this commit itself wrote, for a head signed
        # without re-reading the store: the pins are hashes, so a
        # file corrupted behind them is still named by the next
        # audit, and what is signed is never what the disk claims
        # after the fact.
        files += moved
        self._known_manifest = (generation, dict(pins), files)
        return generation, changes["head"], counts, pins, files

    def _journal(self, changes, blob=None):
        """Journal, apply, manifest, watermark: one whole act."""
        self._write_file(self._store / "journal.json",
                         self._blob(changes) if blob is None else blob)
        self._fsync_dir(self._store)
        self._apply(changes, self._store)
        self._write_manifest(changes["generation"], changes["head"],
                             changes["counts"], changes["pins"])
        self._write_watermark(changes["generation"], changes["head"])
        self._pin_hashes = changes["pins"]
        self._shard_cache = {}
        # No fsync after the unlink: a journal a crash resurrects
        # re-applies idempotently at the same generation.
        os.unlink(self._store / "journal.json")

    def transact(self, work):
        """Open under lock, let ``work`` touch its vaults, commit whole."""
        with self._locked():
            generation, head, counts, pins = self._open()
            payload = _Payload(self)
            result, dirty = work(payload)
            if dirty:
                self._commit(generation + 1, payload, head, counts, pins)
            return result

    def transact_with_manifest(self, work):
        """One act, and the exact manifest it committed (or None).

        The head-custody path: the caller signs and witnesses this
        manifest before the act's result -- signature included --
        is released, so the count is settled under the same lock,
        from the known manifest or one whole audit, never after.
        """
        with self._locked():
            generation, head, counts, pins = self._open()
            payload = _Payload(self)
            result, dirty = work(payload)
            if not dirty:
                return result, None
            files = self._pinned_files(generation, counts, pins)
            return result, self._commit(generation + 1, payload, head,
                                        counts, pins, files)

    # -- snapshot: the one reader of everything, by name -----------------
    def _entries(self, sub):
        names = []
        for name in sorted(os.listdir(self._store / sub)):
            if name.startswith("."):
                continue    # an atomic write's temporary, never memory
            if not name.endswith(".json"):
                raise GuardError(f"unexpected file in guard store: {name}")
            names.append(name)
        return names

    def _all_vaults(self):
        vaults = {}
        for name in self._entries("vaults"):
            body = self._envelope(
                self._read_pinned(self._store, f"vaults/{name}",
                                  "guard vault state"),
                "guard vault state",
                {"format", "version", "guard_id", "vault_id", "record"},
                format="satd-guard-vault", version=2)
            if name != _store_name("vault", body["vault_id"]):
                raise GuardError(
                    "a vault file stands under another vault's name; "
                    "duplicates and plants are refused, not merged")
            if not isinstance(body["record"], dict):
                raise GuardError("malformed guard vault record")
            vaults[body["vault_id"]] = body["record"]
        return vaults

    def _all_decisions(self):
        decisions = {}
        for name in self._entries("decisions"):
            body = self._envelope(
                self._read_pinned(self._store, f"decisions/{name}",
                                  "guard decision"),
                "guard decision",
                {"format", "version", "guard_id", "digest", "decision"},
                format="satd-guard-decision", version=2)
            if name != _store_name("decision", body["digest"]):
                raise GuardError("a decision stands under another name")
            decisions[body["digest"]] = body["decision"]
        return decisions

    def snapshot(self):
        """Everything, audited against every pin the manifest holds.

        ``refusals`` is the verbatim refusals the bounded ledger
        keeps (first and last of each reason); ``refusal_summary``
        is the exact account -- totals, counts, chains, ceilings.
        ``head`` is the act chain an operator can pin outside the
        disk, which is the only thing that closes a rewrite of
        files, pins, manifest and watermark together.
        """
        with self._locked():
            generation, head, counts, pins = self._open()
            self._verify_pins(self._store, pins, counts)
            ledger = self._load_ledger()
            return {"generation": generation, "head": head,
                    "vaults": self._all_vaults(),
                    "decisions": self._all_decisions(),
                    "refusals": _ledger_exact(ledger),
                    "refusal_summary": _ledger_summary(ledger)}

    def compact(self):
        """Absorb legacy segments and crash temporaries; audit the rest.

        Logical state is unchanged -- same generation, head, vaults,
        decisions, markers and refusal account -- and a crash at any
        point leaves the journal to finish it whole on the next
        open, never a mixture counted twice and never files their
        pins do not name.  Decisions, vaults and markers are
        audited (every pin,
        against the manifest, markers against what the records
        claim) and never rewritten, merged or dropped: there is no
        superseded copy of any of them to compact, and an orphan
        marker may be the only evidence a claim was made, so
        inconsistency is a named refusal, not a repair.
        """
        with self._locked():
            generation, head, counts, pins = self._open()
            self._verify_pins(self._store, pins, counts)
            vaults = self._all_vaults()
            decisions = self._all_decisions()
            markers = set()
            for name in self._entries("index"):
                body = self._envelope(
                    self._read_pinned(self._store, f"index/{name}",
                                      "guard index marker"),
                    "guard index marker",
                    {"format", "version", "guard_id", "kind", "key",
                     "vault_id"}, format="satd-guard-index", version=2)
                if name != _store_name(f"index:{body['kind']}",
                                       body["key"]):
                    raise GuardError("a marker stands under another name")
                markers.add((body["kind"], body["key"], body["vault_id"]))
            claimed = {entry for vault_id, record in vaults.items()
                       for entry in _record_indexes(vault_id, record)}
            if markers != claimed:
                raise GuardError(
                    f"guard markers and vault records disagree "
                    f"({len(markers - claimed)} markers no record "
                    f"claims, {len(claimed - markers)} claims with "
                    "no marker); compaction repairs nothing it "
                    "cannot prove -- a rolled-back record looks "
                    "exactly like this")
            def store_bytes():
                return sum(f.stat().st_size for f in self._store.rglob("*")
                           if f.is_file() and not f.is_symlink())
            before = store_bytes()
            segments = self._segments(self._store)
            ledger = self._load_ledger()
            absorbed = 0
            if segments or (ledger["total"] and not (
                    self._store / "refusals" / "ledger.json").exists()):
                # Through the journal, like an act, at the same
                # generation and head: the ledger, the segments it
                # absorbs and their pins move whole or not at all,
                # and a crash inside the deletions is finished by
                # the next open instead of met as a mixture.
                deltas = {"refusals/ledger.json": hashlib.sha256(
                    self._blob(ledger)).hexdigest()}
                for segment, name in segments:
                    if segment <= ledger["absorbed_through"]:
                        deltas[f"refusals/{name}"] = None
                        absorbed += 1
                pin_shards, pins, _moved = self._updated_pins(pins, deltas)
                self._known_manifest = None   # pins moved, same generation
                self._journal(
                    {"format": "satd-guard-journal", "version": 4,
                     "guard_id": self._guard_id,
                     "generation": generation, "vaults": {},
                     "decisions": {}, "refusal_ledger": ledger,
                     "index": [], "counts": counts,
                     "pin_shards": pin_shards, "pins": pins,
                     "head": head})
            temporaries = 0
            # Atomic writes' temporaries, under the lock that every
            # writer holds, so none of them is a write in flight.
            for directory in [self._store] + [self._store / sub
                                              for sub in self._SUBDIRS]:
                for name in os.listdir(directory):
                    if name.startswith(".") and ".tmp." in name:
                        os.unlink(directory / name)
                        temporaries += 1
            return {"generation": generation, "head": head,
                    "vaults": len(vaults), "decisions": len(decisions),
                    "index": len(markers),
                    "refusals_total": ledger["total"],
                    "refusals_exact": len(_ledger_exact(ledger)),
                    "segments_absorbed": absorbed,
                    "temporaries_removed": temporaries,
                    "bytes_before": before, "bytes_after": store_bytes()}

    # -- backup and restore ------------------------------------------------
    # A backup is a directory: the manifest, the store exactly as
    # its pins name it, and a descriptor written last, built in a
    # staging directory under the state lock and renamed in whole,
    # so no crash or concurrent act leaves a torn backup under the
    # name an operator would restore.  Restore verifies the backup
    # whole -- descriptor, manifest hash, every pin -- before the
    # target is touched, then swaps through a restore marker the
    # next open finishes, so an interrupted restore is the old
    # state or the new one, never a mixture.
    #
    # Replay is the hard part, and the rule is exact.  A burned
    # decision forgotten is a signature that can be made twice, so
    # a backup older than anything this disk witnessed is refused,
    # and so is a newer or divergent one: locally, a head cannot
    # prove ancestry, and a backup from a history that forked
    # forgets the acts this one burned however large its generation
    # is.  Where a watermark stands, only the backup that meets it
    # exactly -- same generation, same head -- restores, which is
    # the repair of corrupted or deleted files.  Where nothing
    # stands, no local evidence exists and none is invented: a
    # fresh restore accepts the backup as the operator's word,
    # ``expect_head`` (a head pinned outside the disk) and
    # ``min_generation`` are the witness the operator can bring,
    # and the report names which witness decided.  There is no
    # force flag; moving a watermark aside is a deliberate act
    # outside this tool, not an option inside it.
    def _restore_paths(self):
        name = self._path.name
        return (self._path.with_name(name + ".restore.json"),
                self._path.with_name(name + ".restore-staging"),
                self._path.with_name(name + ".store.replaced"))

    @staticmethod
    def _remove_tree(path):
        if path.is_symlink() or path.is_file():
            os.unlink(path)
            return
        if not path.exists():
            return
        for directory, _, names in os.walk(path, topdown=False):
            for entry in names:
                os.unlink(Path(directory) / entry)
            os.rmdir(directory)

    def _copy_store(self, source, target, pinned, pins):
        """Pinned files and shards only, each hash judged as copied."""
        self._make_dirs(target)
        for relative, expected in sorted(pinned.items()):
            raw = self._read_raw(source / relative, "guard state file")
            if raw is None or hashlib.sha256(raw).hexdigest() != expected:
                raise GuardError(
                    f"guard state file {relative} does not meet its "
                    "pin; refusing to copy it")
            self._write_file(target / relative, raw)
        for shard, expected in sorted(pins.items()):
            raw = self._read_raw(source / "pins" / f"{shard}.json",
                                 "guard pin shard")
            if raw is None or hashlib.sha256(raw).hexdigest() != expected:
                raise GuardError("guard pin shard does not meet the "
                                 "manifest; refusing to copy it")
            self._write_file(target / "pins" / f"{shard}.json", raw)
        for sub in ("",) + self._SUBDIRS:
            self._fsync_dir(target / sub if sub else target)

    def backup(self, destination):
        """One consistent backup, or a named refusal; never torn."""
        destination = Path(destination)
        if destination.exists() or destination.is_symlink():
            raise GuardError(f"backup destination {destination} exists")
        destination.parent.mkdir(parents=True, exist_ok=True)
        staging = destination.with_name(
            f"{destination.name}.tmp.{os.getpid()}")
        if staging.exists() or staging.is_symlink():
            raise GuardError(f"backup staging {staging} already exists")
        with self._locked():
            generation, head, counts, pins = self._open()
            pinned = self._verify_pins(self._store, pins, counts)
            manifest = self._read_raw(self._path, "guard state")
            staging.mkdir()
            try:
                self._copy_store(self._store, staging / "store",
                                 pinned, pins)
                self._write_file(staging / "manifest.json", manifest)
                # The descriptor last: a staging directory without
                # one is a crash, not a backup.
                self._write_file(staging / "backup.json", self._blob(
                    {"format": "satd-guard-backup", "version": 1,
                     "guard_id": self._guard_id,
                     "generation": generation, "head": head,
                     "counts": counts, "files": len(pinned),
                     "manifest_sha256":
                         hashlib.sha256(manifest).hexdigest()}))
                self._fsync_dir(staging)
                os.replace(staging, destination)
            except BaseException:
                self._remove_tree(staging)
                raise
            self._fsync_dir(destination.parent)
            return {"guard_id": self._guard_id, "generation": generation,
                    "head": head, "counts": counts,
                    "files": len(pinned), "backup": str(destination)}

    def _read_backup(self, source):
        """A backup verified whole, before any target is touched."""
        source = Path(source)
        if source.is_symlink() or not source.is_dir():
            raise GuardError(f"guard backup {source} is not a directory")
        if sorted(os.listdir(source)) != ["backup.json", "manifest.json",
                                          "store"]:
            raise GuardError(
                "guard backup holds more or less than a descriptor, "
                "a manifest and a store; refusing it whole")
        descriptor = self._envelope(
            self._read_file(source / "backup.json", "guard backup"),
            "guard backup",
            {"format", "version", "guard_id", "generation", "head",
             "counts", "files", "manifest_sha256"},
            format="satd-guard-backup", version=1)
        manifest = self._envelope(
            self._read_file(source / "manifest.json", "guard state",
                            expected_sha256=descriptor["manifest_sha256"]
                            if _is_hex64(descriptor["manifest_sha256"])
                            else ""),
            "guard state",
            {"format", "version", "guard_id", "generation", "head",
             "counts", "pins"}, format=self._FORMAT, version=4)
        if manifest is None or not _is_int(manifest["generation"]) \
                or manifest["generation"] < 0 \
                or not _is_hex64(manifest["head"]) \
                or not self._valid_counts(manifest["counts"]) \
                or not self._valid_pin_hashes(manifest["pins"]) \
                or any(descriptor[k] != manifest[k] for k in
                       ("generation", "head", "counts")):
            raise GuardError("guard backup descriptor and manifest "
                             "disagree; refusing it whole")
        store = source / "store"
        if (store / "journal.json").exists():
            raise GuardError("guard backup holds a journal; no backup "
                             "of this guard was ever torn that way")
        self._shard_cache = {}
        pinned = self._verify_pins(store, manifest["pins"],
                                   manifest["counts"])
        if descriptor["files"] != len(pinned):
            raise GuardError("guard backup file count disagrees with "
                             "its pins; refusing it whole")
        # The verified bytes themselves: re-reading the manifest at
        # copy time would let a source changed between verification
        # and swap land a manifest no pin was judged against.
        raw = self._read_raw(source / "manifest.json", "guard state")
        if raw is None or hashlib.sha256(
                raw).hexdigest() != descriptor["manifest_sha256"]:
            raise GuardError("guard backup changed while it was being "
                             "verified; refusing it whole")
        return manifest, pinned, raw

    def _finish_restore(self):
        """An interrupted restore, finished whole; no marker, no-op."""
        marker_path, staging, replaced = self._restore_paths()
        marker = self._envelope(
            self._read_file(marker_path, "guard restore marker"),
            "guard restore marker",
            {"format", "version", "guard_id", "generation", "head",
             "manifest_sha256"}, format="satd-guard-restore", version=1)
        if marker is None:
            return False
        if (staging / "store").is_dir():
            if self._store.exists() and replaced.exists():
                raise GuardError(
                    "guard restore met a store, a staging store and "
                    "a replaced store at once; refusing to guess")
            if self._store.exists():
                os.replace(self._store, replaced)
            os.replace(staging / "store", self._store)
            self._fsync_dir(self._path.parent)
        if not self._store.is_dir():
            raise GuardError("guard restore has no store to finish with")
        staged = staging / "manifest.json"
        if staged.is_file():
            raw = self._read_raw(staged, "guard state")
            if hashlib.sha256(raw).hexdigest() != marker["manifest_sha256"]:
                raise GuardError("staged guard manifest does not meet "
                                 "the restore marker")
            self._write_file(self._path, raw)
        else:
            raw = self._read_raw(self._path, "guard state")
            if raw is None or hashlib.sha256(
                    raw).hexdigest() != marker["manifest_sha256"]:
                raise GuardError("guard restore lost its manifest; "
                                 "refusing to guess")
        self._write_watermark(marker["generation"], marker["head"])
        self._remove_tree(staging)
        self._remove_tree(replaced)
        os.unlink(marker_path)
        self._fsync_dir(self._path.parent)
        return True

    def restore(self, source, expect_head=None, min_generation=None):
        """Restore a verified backup; the replay rules are above."""
        manifest, pinned, raw = self._read_backup(source)
        generation, head = manifest["generation"], manifest["head"]
        if expect_head is not None and expect_head != head:
            raise GuardError(
                "guard backup head does not meet the head pinned "
                "outside the disk; refusing it whole")
        if min_generation is not None and generation < min_generation:
            raise GuardError(
                f"guard backup stands at generation {generation}, "
                f"below the {min_generation} the operator witnessed")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._locked():
            self._finish_restore()
            mark = self._read_watermark()
            if mark is not None:
                witness = "watermark"
                if generation < mark["generation"]:
                    raise GuardError(
                        f"guard backup stands at generation "
                        f"{generation} where this disk witnessed "
                        f"{mark['generation']}; restoring it would "
                        "forget burned decisions and spent nonces -- "
                        "refused, with no force flag")
                if (generation, head) != (mark["generation"],
                                          mark["head"]):
                    raise GuardError(
                        "guard backup is newer than or divergent from "
                        "what this disk witnessed, and a head cannot "
                        "prove ancestry locally; it may forget acts "
                        "this history burned -- refused whole")
            elif self._path.exists() or self._store.exists():
                raise GuardError(
                    "guard state stands here with no watermark; open "
                    "it first (an older state upgrades and is "
                    "witnessed) or move it aside deliberately -- "
                    "restore never guesses over memory")
            else:
                witness = "expected_head" if expect_head else (
                    "min_generation" if min_generation is not None
                    else "none_fresh_disk")
            marker_path, staging, _ = self._restore_paths()
            self._remove_tree(staging)    # unmarked: never committed
            staging.mkdir()
            try:
                self._copy_store(Path(source) / "store",
                                 staging / "store", pinned,
                                 manifest["pins"])
                self._write_file(staging / "manifest.json", raw)
                self._shard_cache = {}
                self._verify_pins(staging / "store", manifest["pins"],
                                  manifest["counts"])
                self._fsync_dir(staging)
            except BaseException:
                self._remove_tree(staging)
                raise
            # The marker is the commit point: before it the target
            # is untouched, after it any open finishes the swap.
            self._write_file(marker_path, self._blob(
                {"format": "satd-guard-restore", "version": 1,
                 "guard_id": self._guard_id, "generation": generation,
                 "head": head,
                 "manifest_sha256": hashlib.sha256(raw).hexdigest()}))
            self._fsync_dir(self._path.parent)
            self._finish_restore()
            opened = self._open()
            self._verify_pins(self._store, opened[3], opened[2])
            return {"guard_id": self._guard_id, "generation": generation,
                    "head": head, "counts": manifest["counts"],
                    "files": len(pinned), "witness": witness,
                    "state": str(self._path)}


def backup_guard_state(state_path, guard_id, destination):
    """Open a guard state whole, then back it up; see _State.backup."""
    return _State(state_path, guard_id).backup(destination)


def restore_guard_state(source, state_path, guard_id, expect_head=None,
                        min_generation=None):
    """Restore into a state path, witnessed; see _State.restore."""
    state = _State.__new__(_State)
    state._init_paths(state_path, guard_id)
    if state._path.is_symlink() or state._store.is_symlink():
        raise GuardError("symlink at guard state path")
    return state.restore(source, expect_head=expect_head,
                         min_generation=min_generation)



# ----------------------------------------------------------------- guard
class GuardNode:
    """One guard: own key, pinned set, durable memory, no trust.

    ``now`` and ``breaker_active`` are the guard's own clock and
    observation, parameters of the node and never fields of a
    request -- a requester who could state the time or the breaker
    could state away the policy.  Deriving the breaker from the
    hour-over-hour TWAP itself is keeper work this emulation does
    not run; the input is labelled, not hidden.
    """

    #: Only the labelled legacy proof class sets this, on the class.
    #: It is read off ``type(self)``, so flipping it on a live
    #: instance reopens nothing.  Code that can define a new class
    #: in this process already holds the secret and can sign
    #: anything; this gate is policy reachability, not a sandbox.
    _legacy_unbuffered_proof = False

    def _refuse_retired_unbuffered(self, act):
        if act in UNBUFFERED_ACTS \
                and type(self)._legacy_unbuffered_proof is not True:
            _refuse("unbuffered_form_retired",
                    f"{act} is an act of the unbuffered form, refused "
                    "at funding by council decision and retired at "
                    "the guard: the one form this guard signs locks "
                    "2C plus the exact policy buffer "
                    "(buffered_guard.py); the unbuffered acts survive "
                    "only as the labelled historical proof, "
                    "LegacyUnbufferedGuardNode, which no policy node "
                    "is")

    def __init__(self, guard_id, secret, state_path, *, guard_xonly,
                 tier_pubkeys, chain_observer_xonly,
                 burn_observer_xonly, external_head=None,
                 head_custodian=None):
        if guard_id not in range(1, GUARD_COUNT + 1):
            raise GuardError("guard_id must be 1..7")
        self.guard_id = guard_id
        self._secret = bytes(secret)
        self._guards = tuple(bytes(k) for k in guard_xonly)
        if len(self._guards) != GUARD_COUNT \
                or bip340.pubkey_from_secret(self._secret) \
                != self._guards[guard_id - 1]:
            raise GuardError(
                "the guard's secret is not the pinned key for its id")
        taproot_scripts.guard_fragment(self._guards)   # seven real keys
        self._tiers = dict(tier_pubkeys)
        attestation_v3.tier_oracle_set_id_v3(self._tiers)
        self._chain_observer = bytes(chain_observer_xonly)
        self._burn_observer = bytes(burn_observer_xonly)
        for what, key in (("chain observer", self._chain_observer),
                          ("burn observer", self._burn_observer)):
            if len(key) != 32 or bip340._lift_x(
                    int.from_bytes(key, "big")) is None:
                raise GuardError(f"{what} key is not a curve point")
        self.policy_set_id = self._base_policy_set_id(self._guards)
        self._prior_guard_sets = ()
        self._prior_policy_ids = None
        # A pinned head is signature-verified against the pinned
        # set before the store is touched; no head is the declared
        # unkeyed behaviour, never a silent claim of this one.
        self.external_head = None if external_head is None else (
            verify_external_head(external_head, self.pubkey, guard_id)
            if isinstance(external_head, dict) else
            load_external_head(external_head, self.pubkey, guard_id))
        # Head custody (head_custody.py): an off-store witness that
        # must accept every act's signed head before that act's
        # result is released.  Its latest head is the pin this
        # guard opens against -- a store rolled back, advanced or
        # rewritten behind it refuses at construction, exactly as
        # a pinned file would, and a second pin that disagrees is
        # a named conflict, never a choice made in silence.
        self._custodian = head_custodian
        self._pending_head = None
        self.head_receipt = None
        if head_custodian is not None:
            if head_custodian.guard_id != guard_id \
                    or bytes(head_custodian.guard_xonly) != self.pubkey:
                raise GuardError(
                    "head custodian witnesses another guard; refusing "
                    "custody that could never accept this guard's head")
            state = Path(state_path)
            store = state.with_name(state.name + ".store").resolve()
            custody = Path(head_custodian.path).resolve()
            if custody == store or store in custody.parents \
                    or custody == state.resolve():
                raise GuardError(
                    "head custodian stands inside the guard store it "
                    "witnesses; a witness whoever holds the disk can "
                    "also rewrite closes nothing")
            history = head_custodian.guard_set_history()
            if history:
                # A witnessed rotation chain (guard_set_rotation.py):
                # this node must pin the set the witness stands at,
                # and its decision memory is bridged over every
                # earlier set in _run.
                if history[-1] != self._guards:
                    raise GuardError(
                        "the pinned guard set is not the set the "
                        "head witness stands at; refusing to sign "
                        "at an epoch custody never moved to")
                self._prior_guard_sets = tuple(history[:-1])
            latest = head_custodian.latest_statement()
            if latest is not None:
                # The boundary head may be the retiring key's; the
                # custodian verifies it under the key that owned
                # its generation.
                latest = head_custodian.verified_latest_statement()
                if self.external_head is not None \
                        and self.external_head != latest:
                    raise GuardError(
                        "the pinned external head and the custodian's "
                        "latest head disagree; refusing to pick one")
                self.external_head = latest
                self.head_receipt = head_custodian.latest_receipt()
        self._state = _State(state_path, guard_id,
                             external_head=self.external_head)

    @property
    def pubkey(self):
        return self._guards[self.guard_id - 1]

    def _base_policy_set_id(self, guards):
        h = hashlib.sha256(b"SATD-GUARD-POLICY-SET-v1\x00")
        for key in guards:
            h.update(key)
        for tier in attestation_v3.TIER_ORDER_V3:
            h.update(self._tiers[tier])
        h.update(self._chain_observer)
        h.update(self._burn_observer)
        return h.hexdigest()

    def _policy_set_id_for(self, guards):
        """This form's policy set id over another epoch's guards.

        The buffered form folds in more (fund script, Rust set id)
        and overrides this, so the decision-memory bridge in
        ``_run`` derives earlier digests exactly as the earlier
        node derived them, never approximately.
        """
        return self._base_policy_set_id(guards)

    def snapshot(self):
        return self._state.snapshot()

    def compact(self):
        """Bounded-ledger compaction and full audit; see _State.compact.

        Refused under head custody: compaction moves pins at the
        same generation, which is exactly the shape a forked head
        has, and a custodian that accepted it could not refuse the
        fork.  Compact before enrolling; the modern ledger is
        bounded without it.
        """
        if self._custodian is not None \
                and self._custodian.latest_statement() is not None:
            raise GuardError(
                "compaction under head custody is refused: it moves "
                "pins at the same generation, the shape of a forked "
                "head -- compact before enrolling, never ask the "
                "witness to bless a same-generation rewrite")
        return self._state.compact()

    def backup(self, destination):
        """One consistent, pin-verified backup; see _State.backup."""
        return self._state.backup(destination)

    def _sign_head(self, manifest):
        generation, head, counts, pins, files = manifest
        body = {"format": "satd-guard-external-head", "version": 1,
                "guard_id": self.guard_id,
                "guard_xonly": self.pubkey.hex(),
                "generation": generation, "head": head,
                "counts": counts, "files": files,
                "manifest_digest": _manifest_digest(
                    self.guard_id, generation, head, counts, pins)}
        return {**body, "signature": bip340.schnorr_sign(
            self._secret,
            _digest("SATD-GUARD-EXTERNAL-HEAD-v1", body)).hex()}

    def enroll_head_custody(self, *, now):
        """The deliberate first witness; never automatic, never twice.

        An empty custodian has seen nothing, so the head it accepts
        first is trusted on the operator's word that this store is
        the guard's real memory -- which is why enrolling is a
        named act, not a constructor side effect.  A custodian
        that already holds a head refuses re-enrollment whole:
        blessing an advanced or rewritten store by enrolling again
        is exactly the rollback custody exists to refuse.  Recovery
        from a halted guard is a fresh custodian and this act,
        taken by the operator with the halt in front of them.
        """
        if self._custodian is None:
            raise GuardError("no head custodian is attached")
        if self._custodian.latest_statement() is not None:
            raise GuardError(
                "head custody is already enrolled; re-enrolling "
                "would bless whatever the store now claims -- "
                "refused, never a repair")
        statement = self._sign_head(self._state.audited_manifest())
        self.head_receipt = self._custodian.witness(statement, now=now)
        self.external_head = statement
        return self.head_receipt

    def _witnessed_transact(self, transact, now):
        """Commit one act; release its result only once witnessed.

        Without a custodian this is the plain transact, declared.
        With one, the cadence is not a clock interval but every
        act: the signed head of the manifest the commit itself
        wrote must be accepted off-store -- exactly one generation
        past the last witnessed head -- before the result, act
        signature included, leaves this process.  A head exported
        on a timer still leaves every signature since the last
        export forgettable by rollback (reproduced 2026-12-18:
        five signatures past a pinned head, the disk rolled back
        whole, the same statement signed again); witnessing before
        release leaves none.  Staleness is therefore measured in
        generations, not seconds: an idle guard's old head over an
        unchanged store witnesses everything, and one unwitnessed
        generation witnesses nothing.  If the witness fails, the
        act stays committed and its signature is withheld; the
        pending head is retried before any later act, and a crash
        in that window halts the guard at the next open (store past
        the custodian's head), fail-closed, with no signature for
        the halted act ever released.
        """
        if self._custodian is None:
            return self._state.transact(transact)
        if self._custodian.latest_statement() is None:
            raise GuardError(
                "head custodian attached but never enrolled; "
                "refusing to sign unwitnessed -- enroll deliberately "
                "(enroll_head_custody) or detach it")
        if bytes(self._custodian.guard_xonly) != self.pubkey:
            # Rotated out (guard_set_rotation.py): refuse before the
            # commit, so a retiring process that can see the witness
            # move does not even advance the store its successor
            # inherits.  One that cannot -- another process, a stale
            # custodian object -- commits, gets no head witnessed,
            # releases no signature and halts the guard fail-closed
            # at the next open; quiescing the old process is the
            # operational half, named there.
            raise GuardError(
                "the head witness stands at a successor key for "
                "this guard; a retired key signs nothing new")
        if self._pending_head is not None:
            self.head_receipt = self._custodian.witness(
                self._pending_head, now=now)
            self.external_head, self._pending_head = \
                self._pending_head, None
        result, manifest = self._state.transact_with_manifest(transact)
        if manifest is None:
            return result
        statement = self._sign_head(manifest)
        try:
            self.head_receipt = self._custodian.witness(statement,
                                                        now=now)
        except Exception as exc:
            self._pending_head = statement
            raise GuardError(
                f"act committed at generation {statement['generation']} "
                f"but its head was not witnessed ({exc}); the act's "
                "signature is withheld and no later act runs until "
                "the witness accepts this head") from exc
        self.external_head = statement
        return result

    def export_external_head(self, path=None):
        """Sign the audited manifest whole; optionally write it off-store.

        The statement covers generation, act-chain head, counts,
        pinned-file count and a digest of every pin-shard hash, so
        the consistent rewrite that keeps generation and head
        byte-identical still moves what was signed.  Written only
        outside the store and never over the state itself: a head
        whoever holds the disk can also rewrite witnesses nothing,
        and where the operator then keeps it is custody this
        emulation does not run.
        """
        statement = self._sign_head(self._state.audited_manifest())
        if path is not None:
            path = Path(path)
            store = self._state._store.resolve()
            if path.resolve() == store \
                    or store in path.resolve().parents \
                    or path.resolve() == self._state._path.resolve() \
                    or path.is_symlink():
                raise GuardError(
                    "external head must live outside the guard "
                    "store; a head on the disk it witnesses closes "
                    "nothing")
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, _canonical(statement))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, path)
        return statement

    # -- decision plumbing ---------------------------------------------
    def _run(self, act, now, work):
        """Verify, burn the decision durably, only then return a signature."""
        def transact(payload):
            try:
                self._refuse_retired_unbuffered(act)
                body, apply = work(payload)
            except _Refuse as refusal:
                payload["refusals"].append(
                    {"act": act, "at": now, "reason": refusal.reason,
                     "detail": refusal.detail})
                return ({"signed": False, "guard_id": self.guard_id,
                         "act": act, "reason": refusal.reason,
                         "detail": refusal.detail}, True)
            statement = {"act": act, "policy_set_id": self.policy_set_id,
                         "body": body}
            digest = statement_digest(statement).hex()
            if self._prior_policy_ids is None:
                self._prior_policy_ids = tuple(
                    self._policy_set_id_for(guards)
                    for guards in self._prior_guard_sets)
            # The digest folds in the policy set id, so without this
            # a successor over the inherited store signed the
            # identical act and body a second time (reproduced
            # 2026-12-18): the same statement under every earlier
            # witnessed set is the same decision.  At most 32
            # epochs of hashing and dict lookups, no cryptography.
            replayed = digest if digest in payload["decisions"] else \
                next((earlier for earlier in (
                    statement_digest({**statement,
                                      "policy_set_id": prior}).hex()
                    for prior in self._prior_policy_ids)
                    if earlier in payload["decisions"]), None)
            if replayed is not None:
                payload["refusals"].append(
                    {"act": act, "at": now, "reason": "replay_refused",
                     "detail": replayed})
                return ({"signed": False, "guard_id": self.guard_id,
                         "act": act, "reason": "replay_refused",
                         "detail": "this exact statement was already "
                                   "signed; signatures are not re-issued"},
                        True)
            apply(payload)
            signature = bip340.schnorr_sign(
                self._secret, bytes.fromhex(digest))
            payload["decisions"][digest] = {"act": act, "at": now}
            return ({"signed": True, "guard_id": self.guard_id,
                     "act": act, "statement": statement,
                     "signature": signature.hex()}, True)
        return self._witnessed_transact(transact, now)

    def _vault(self, payload, vault_id, form="unbuffered"):
        record = payload["vaults"].get(vault_id)
        _require(record is not None, "unknown_vault",
                 "this guard never approved that vault's setup; it "
                 "signs nothing from terms a request carries in")
        _require(record.get("form", "unbuffered") == form,
                 "vault_form_mismatch",
                 f"that vault was approved in the "
                 f"{record.get('form', 'unbuffered')} form; a "
                 f"{form} act never runs on it, so no split, script "
                 "or amount from one form can ride the other's acts")
        return record

    def _check_fee(self, fee, total, cap_bps, what):
        _require(1 <= fee <= total * cap_bps // 10_000, "fee_out_of_policy",
                 f"{what} fee {fee} sats outside 1.."
                 f"{total * cap_bps // 10_000} ({cap_bps} bps of the "
                 "vault); an uncapped fee is a theft channel to a "
                 "colluding miner")

    def _attested_price(self, attestation, vault_id, types, now, breaker):
        _require(isinstance(attestation, dict)
                 and attestation.get("attestation_type") in types,
                 "attestation_refused",
                 f"attestation type must be one of {sorted(types)}")
        verdict = attestation_v3.verify_attestation_v3(
            attestation, tier_pubkeys=self._tiers,
            breaker_active=breaker, now=now, expected_vault_id=vault_id)
        _require(verdict.accepted, "attestation_refused",
                 f"{verdict.reason}: {verdict.detail}")
        return attestation["price_usd_cents"]

    # -- setup ----------------------------------------------------------
    def _verify_setup(self, request, now, breaker):
        """The whole terms check, shared by setup and the roll successor."""
        _exact_keys(request, {"terms", "scripts", "cet_fee_sats",
                              "refund_updates",
                              "escrow_fallback_locktime",
                              "entry_attestation"}, "setup request")
        claimed = request["terms"]
        _exact_keys(claimed, {"vault_id", "user_pubkey", "hp_pubkey",
                              "p0_cents", "mint_cents",
                              "collateral_sats", "created_at",
                              "maturity"}, "terms")
        for field in ("p0_cents", "mint_cents", "collateral_sats",
                      "created_at", "maturity"):
            _int(claimed, field)
        user = _hex(claimed, "user_pubkey", 33)
        hp = _hex(claimed, "hp_pubkey", 33)
        terms = derive_terms(
            user, hp, _int(claimed, "p0_cents"), _int(claimed, "mint_cents"),
            _int(claimed, "created_at", low=0))
        _require(claimed == terms, "terms_do_not_rederive",
                 "claimed vault id, collateral or maturity is not what "
                 "the primitive fields derive")
        _require(terms["created_at"] <= now + 600, "vault_from_the_future")
        _require(now < terms["maturity"], "setup_after_maturity",
                 "a vault whose life is over cannot be set up")
        verdict = attestation_v3.verify_entry_price(
            request["entry_attestation"], tier_pubkeys=self._tiers,
            vault_id=terms["vault_id"], p0_cents=terms["p0_cents"],
            funding_at=terms["created_at"], breaker_active=breaker)
        _require(verdict.accepted, "entry_price_refused",
                 f"{verdict.reason}: {verdict.detail}")
        _require(request["refund_updates"] == REFUND_UPDATES,
                 "refund_schedule_out_of_policy",
                 f"policy is exactly {REFUND_UPDATES} daily updates")
        fallback = (terms["maturity"]
                    + ESCROW_FALLBACK_AFTER_MATURITY_SECONDS)
        _require(request["escrow_fallback_locktime"] == fallback,
                 "fallback_out_of_policy",
                 "the CLTV fallback is maturity + 180 days by policy, "
                 "not a number the pair chooses")
        fee = _int(request, "cet_fee_sats")
        self._check_fee(fee, 2 * terms["collateral_sats"],
                        PRESIGNED_FEE_CAP_BPS, "CET")
        try:
            scripts = {
                "vault": taproot_scripts.vault_script(
                    self._guards, user, hp).hex(),
                "escrow": taproot_scripts.escrow_script(
                    self._guards, user, fallback).hex(),
                "hp": taproot_scripts.hp_payout_script(hp).hex(),
            }
        except taproot_scripts.ScriptError as exc:
            _refuse("bad_terms", str(exc))
        _require(request["scripts"] == scripts, "scripts_do_not_rederive",
                 "a declared script is not the guarded script this "
                 "set and these parties derive; the escrow is not an "
                 "address the requester gets to name")
        # Every CET the bundle will lock to, recomputed: 603 outcomes,
        # tails included, each relayable and conserving exactly.
        cet_hash = hashlib.sha256(b"SATD-GUARD-CET-SET-v1\x00")
        for outcome in combined_coverage.outcomes():
            price = _grid_price_cents(terms["p0_cents"], outcome.price_bps)
            outputs = split_outputs(terms, *settle_sats(terms, price), fee)
            cet_hash.update(_canonical(
                [outcome.index, outcome.kind, price, outputs]))
        schedule = refund_schedule(terms["maturity"])
        initial = split_outputs(
            terms, *settle_sats(terms, terms["p0_cents"]), fee)
        record = {
            "terms": terms, "scripts": scripts, "cet_fee_sats": fee,
            "escrow_fallback_locktime": fallback,
            "refund_schedule": schedule,
            "cet_set_digest": cet_hash.hexdigest(),
            "bundle_digest": None, "bundle_content_digest": None,
            "bundle_guard_set": None,
            "refunds": {"0": {"slot": 0, "price_cents": terms["p0_cents"],
                              "locktime": schedule[0], "fee_sats": fee,
                              "outputs": initial}},
            "rolled_to": None, "escrow": None,
        }
        body = {"vault_id": terms["vault_id"], "terms": terms,
                "scripts": scripts, "cet_fee_sats": fee,
                "escrow_fallback_locktime": fallback,
                "refund_schedule": schedule,
                "cet_set_digest": record["cet_set_digest"],
                "entry_attestation": request["entry_attestation"]}
        return record, body

    def setup_terms(self, request, *, now, breaker_active=False):
        def work(payload):
            record, body = self._verify_setup(request, now, breaker_active)
            vault_id = record["terms"]["vault_id"]
            _require(vault_id not in payload["vaults"],
                     "vault_already_approved",
                     "one vault id, one setup; a second set of scripts "
                     "or fees under it is refused, not merged")
            return body, lambda p: p["vaults"].__setitem__(vault_id, record)
        return self._run("setup_terms", now, work)

    def _verify_bundle(self, payload, vault_id, entries):
        # Count before any scan: the committed bundle is exactly
        # 21 subsets x 603 outcomes, and 200,000 distinct entries
        # cost ~1.7 s of verification before the set comparison
        # refused them.  At or under the count the original
        # verifier judges, with its original reasons.
        _require(not isinstance(entries, (list, tuple))
                 or len(entries) <= 21 * 603,
                 "bundle_refused",
                 "more entries than the committed 21 x 603 bundle")
        _require(isinstance(entries, (list, tuple))
                 and all(isinstance(e, combined_coverage.BundleEntry)
                         for e in entries),
                 "malformed_request", "bundle entries must be BundleEntry "
                 "objects (transport encoding is not implemented)")
        try:
            summary = combined_coverage.verify_bundle(entries)
        except combined_coverage.CoverageBundleError as exc:
            _refuse("bundle_refused", str(exc))
        signatures = [bytes(s) for e in entries for s in e.guard_signatures]
        _require(len(set(signatures)) == len(signatures),
                 "bundle_refused",
                 "a guard adaptor signature is reused across entries")
        digest = bundle_digest(vault_id, entries)
        # Reuse is judged on the unbound content: the bound digest of
        # the same entries under another vault differs by construction.
        content = bundle_digest("00" * 32, entries)
        # One marker file, not a scan of every vault (per-vault store).
        _require(payload.index_owner("bundle", content)
                 in (None, vault_id),
                 "bundle_refused",
                 "this bundle is already bound to another vault")
        return digest, content, summary

    def setup_bundle(self, request, *, now):
        def work(payload):
            _exact_keys(request, {"vault_id", "entries"}, "bundle request")
            record = self._vault(payload, request["vault_id"])
            _require(record["bundle_digest"] is None,
                     "bundle_already_approved")
            _require(now < record["terms"]["maturity"],
                     "setup_after_maturity")
            digest, content, summary = self._verify_bundle(
                payload, request["vault_id"], request["entries"])
            body = {"vault_id": request["vault_id"],
                    "cet_set_digest": record["cet_set_digest"],
                    "bundle_digest": digest,
                    "entries": summary["entries"],
                    "subsets": summary["subsets"],
                    "outcomes": summary["outcomes"],
                    "guard_set": list(summary["guard_set"]),
                    "guard_signatures": summary["guard_signatures"],
                    "cryptographic_adaptor_verification":
                        "not done here: Rust verify_guard_adaptor wiring"}
            def apply(p):
                kept = p["vaults"][request["vault_id"]]
                kept["bundle_digest"] = digest
                kept["bundle_content_digest"] = content
                kept["bundle_guard_set"] = list(summary["guard_set"])
            return body, apply
        return self._run("setup_bundle", now, work)

    # -- refund update ----------------------------------------------------
    def refund_update(self, request, *, now, breaker_active=False):
        """One daily slot at an attested price, decrementing locktime.

        No ``refund`` attestation type exists in v3; the live price
        check is ``roll_check``, and that is what policy requires,
        vault-bound and fresh.  The split is the exact attested-price
        split of Rust ``refund_tx_v2`` -- with one policy correction:
        the builder accepts any price, so at 16x a refund would pay
        the escrow half the committed tail-high CET and the HP would
        prefer the refund to the CET.  Guards sign only the price
        clamped to the committed 0.5x-8.0x range.  Inside the range
        the exact split may differ from the nearest grid CET by at
        most the half-step quantization; the timelock ordering (CET
        now, refund at maturity + 7 days at the earliest) is the
        protection the design names, not a second clamp.
        """
        def work(payload):
            _exact_keys(request, {"vault_id", "slot", "attestation",
                                  "fee_sats", "outputs", "locktime"},
                        "refund request")
            record = self._vault(payload, request["vault_id"])
            terms = record["terms"]
            _require(record["bundle_digest"] is not None,
                     "vault_not_funded_shape",
                     "no whole bundle, no funded vault, no refund")
            _require(record["rolled_to"] is None and record["escrow"] is None,
                     "vault_already_spent")
            slot = _int(request, "slot")
            signed = sorted(int(s) for s in record["refunds"])
            _require(slot == signed[-1] + 1 and slot <= REFUND_UPDATES,
                     "refund_slot_out_of_order",
                     f"slots are sequential; next is {signed[-1] + 1} "
                     f"of {REFUND_UPDATES}")
            due = terms["created_at"] + slot * 86_400
            _require(now >= due, "refund_slot_not_due",
                     "a future slot signed today at a favourable price "
                     "is how the pair burns the crash update")
            locktime = record["refund_schedule"][slot]
            _require(now < locktime, "refund_slot_stale")
            _require(request["locktime"] == locktime,
                     "refund_locktime_mismatch",
                     "the locktime is the schedule pinned at setup")
            price = self._attested_price(
                request["attestation"], terms["vault_id"],
                {"roll_check"}, now, breaker_active)
            clamped = min(max(price, _grid_price_cents(terms["p0_cents"],
                                                       5_000)),
                          _grid_price_cents(terms["p0_cents"], 80_000))
            fee = _int(request, "fee_sats")
            self._check_fee(fee, 2 * terms["collateral_sats"],
                            LIVE_FEE_CAP_BPS, "refund")
            outputs = split_outputs(terms, *settle_sats(terms, clamped), fee)
            _require(request["outputs"] == outputs,
                     "refund_split_mismatch",
                     f"the attested split is {outputs}; one satoshi "
                     "better for either party is a different refund")
            body = {"vault_id": terms["vault_id"], "slot": slot,
                    "attested_price_cents": price,
                    "clamped_price_cents": clamped, "locktime": locktime,
                    "fee_sats": fee, "outputs": outputs,
                    "scripts": record["scripts"],
                    "attestation": request["attestation"]}
            def apply(p):
                p["vaults"][terms["vault_id"]]["refunds"][str(slot)] = {
                    "slot": slot, "price_cents": clamped,
                    "locktime": locktime, "fee_sats": fee,
                    "outputs": outputs}
            return body, apply
        return self._run("refund_update", now, work)

    # -- cooperative roll -------------------------------------------------
    def cooperative_roll(self, request, *, now, breaker_active=False):
        """Old vault into a whole-verified successor, amounts exact.

        Canonical amounts (the specification says "the attested split
        rolled forward" and no more): same mint, ``P0`` of the
        successor equal to the attested price, ``C2`` its collateral.
        The user leg of the attested split is exactly ``C2`` inside
        the committed range, so the HP leg covers its new side plus
        change when the price rose, and tops up the shortfall when it
        fell; the miner fee comes from the HP excess or the top-up,
        never from the successor's collateral and never as a SATD
        fee (rolls are free in the engine).  A dust change output is
        refused -- adjust the fee, do not fold holder money silently.
        The successor's entry attestation is checked with the breaker
        off only because the roll price attestation already passed
        breaker policy at the same price: an ``entry`` check under a
        breaker would refuse every roll in one, and the breaker
        pauses minting, never exits.
        """
        def work(payload):
            _exact_keys(request, {"old_vault_id", "price_attestation",
                                  "new_setup", "new_bundle_entries",
                                  "new_vault_sats", "hp_change_sats",
                                  "hp_change_script", "topup_sats",
                                  "fee_sats"}, "roll request")
            record = self._vault(payload, request["old_vault_id"])
            terms = record["terms"]
            _require(record["bundle_digest"] is not None,
                     "vault_not_funded_shape")
            _require(record["rolled_to"] is None and record["escrow"] is None,
                     "vault_already_spent")
            _require(now < terms["maturity"] + 7 * 86_400,
                     "roll_in_refund_era",
                     "the earliest refund is live; a roll now races it")
            price = self._attested_price(
                request["price_attestation"], terms["vault_id"],
                {"roll_check", "maturity"}, now, breaker_active)
            _require(now >= terms["maturity"]
                     or auto_roll.roll_trigger_fires(terms["p0_cents"],
                                                     price),
                     "roll_not_due",
                     "neither maturity nor the +-30% trigger; repeated "
                     "undue rolls would defer maturity forever")
            _require(terms["p0_cents"] * 5_000 <= price * 10_000
                     <= terms["p0_cents"] * 80_000,
                     "roll_outside_committed_range",
                     "below 0.5x the vault is short and settles, above "
                     "8.0x the clamp CET pays the escrow more than a "
                     "roll at the exact price would lock")
            new_record, new_body = self._verify_setup(
                request["new_setup"], now, False)
            new = new_record["terms"]
            _require(new["vault_id"] not in payload["vaults"],
                     "vault_already_approved")
            _require(new["mint_cents"] == terms["mint_cents"],
                     "roll_changes_mint",
                     "a roll touches no SATD: same mint, to the cent")
            _require(new["p0_cents"] == price, "roll_entry_not_attested",
                     "the successor's P0 is the attested price exactly")
            fee = _int(request, "fee_sats")
            self._check_fee(fee, 2 * terms["collateral_sats"],
                            LIVE_FEE_CAP_BPS, "roll")
            _user, hp_leg = settle_sats(terms, price)
            c2 = new["collateral_sats"]
            excess = hp_leg - c2
            if excess >= fee:
                topup, change = 0, excess - fee
            else:
                topup, change = fee - excess, 0
            _require(change == 0 or change > P2TR_DUST_SATS,
                     "dust_change", "adjust the fee; dust change is "
                     "not folded anywhere silently")
            expected = {"new_vault_sats": 2 * c2, "hp_change_sats": change,
                        "hp_change_script": record["scripts"]["hp"],
                        "topup_sats": topup, "fee_sats": fee}
            claimed = {k: request[k] for k in expected}
            _require(claimed == expected, "roll_amounts_mismatch",
                     f"the attested split rolled forward is {expected}; "
                     "any other change, top-up or destination diverts "
                     "collateral")
            # The expensive whole-bundle check runs last: a roll that
            # diverts a satoshi is refused without burning the guard
            # on 12,663 entries first.
            digest, content, summary = self._verify_bundle(
                payload, new["vault_id"], request["new_bundle_entries"])
            body = {"old_vault_id": terms["vault_id"],
                    "attested_price_cents": price,
                    "new_vault_id": new["vault_id"],
                    "new_setup": new_body, "new_bundle_digest": digest,
                    "new_bundle_guard_set": list(summary["guard_set"]),
                    "amounts": expected,
                    "old_scripts": record["scripts"],
                    "price_attestation": request["price_attestation"]}
            def apply(p):
                new_record["bundle_digest"] = digest
                new_record["bundle_content_digest"] = content
                new_record["bundle_guard_set"] = list(summary["guard_set"])
                p["vaults"][new["vault_id"]] = new_record
                p["vaults"][terms["vault_id"]]["rolled_to"] = new["vault_id"]
            return body, apply
        return self._run("cooperative_roll", now, work)

    # -- escrow -------------------------------------------------------------
    def observe_settlement(self, evidence, *, now):
        """Intake, not a signing act: the escrow is funded, exactly.

        The observer signature is the gap 7 seam; the amount is not
        taken from it.  A CET settlement must pay the escrow the
        re-derived split of the named outcome, a refund settlement
        the split this guard signed for that slot -- an observation
        of any other amount is refused, however well signed.
        """
        def transact(payload):
            try:
                self._refuse_retired_unbuffered("observe_settlement")
                _exact_keys(evidence, {"vault_id", "source", "escrow_sats",
                                       "obligation_cents", "txid",
                                       "confirmations", "signature"},
                            "settlement evidence")
                fields = {k: v for k, v in evidence.items()
                          if k != "signature"}
                _require(bip340.schnorr_verify(
                    self._chain_observer,
                    settlement_evidence_digest(fields),
                    _hex(evidence, "signature", 64)),
                    "evidence_not_from_pinned_observer")
                record = self._vault(payload, evidence["vault_id"])
                terms = record["terms"]
                _require(record["bundle_digest"] is not None,
                         "vault_not_funded_shape")
                _require(record["rolled_to"] is None, "vault_already_spent",
                         "a rolled vault has no escrow to fund")
                _require(record["escrow"] is None, "settlement_already_observed")
                _hex(evidence, "txid", 32)
                _require(_int(evidence, "confirmations")
                         >= MIN_SETTLEMENT_CONFIRMATIONS,
                         "settlement_unconfirmed")
                obligation = _int(evidence, "obligation_cents")
                _require(0 < obligation <= terms["mint_cents"],
                         "obligation_out_of_range",
                         "remaining obligation is positive and never "
                         "above the mint")
                source = evidence["source"]
                _require(isinstance(source, dict)
                         and source.get("kind") in ("cet", "refund"),
                         "malformed_request", "source kind cet or refund")
                if source["kind"] == "cet":
                    _exact_keys(source, {"kind", "outcome_index"}, "source")
                    index = _int(source, "outcome_index", low=0, high=602)
                    outcome = combined_coverage.outcomes()[index]
                    price = _grid_price_cents(terms["p0_cents"],
                                              outcome.price_bps)
                    expected = split_outputs(
                        terms, *settle_sats(terms, price),
                        record["cet_fee_sats"])["escrow_sats"]
                else:
                    _exact_keys(source, {"kind", "slot"}, "source")
                    slot = str(_int(source, "slot"))
                    _require(slot in record["refunds"],
                             "refund_never_signed",
                             "this guard signed no such refund slot")
                    _require(now >= record["refunds"][slot]["locktime"],
                             "refund_before_locktime")
                    expected = record["refunds"][slot]["outputs"]["escrow_sats"]
                _require(evidence["escrow_sats"] == expected,
                         "escrow_amount_mismatch",
                         f"the committed split pays the escrow {expected} "
                         "sats; an observation of another amount is "
                         "another transaction")
                record["escrow"] = {
                    "source": source, "txid": evidence["txid"],
                    "total_sats": expected, "current_sats": expected,
                    "obligation_cents": obligation,
                    "remaining_cents": obligation, "burned_ids": []}
                return ({"accepted": True, "guard_id": self.guard_id,
                         "vault_id": terms["vault_id"],
                         "escrow_sats": expected,
                         "obligation_cents": obligation}, True)
            except _Refuse as refusal:
                payload["refusals"].append(
                    {"act": "observe_settlement", "at": now,
                     "reason": refusal.reason, "detail": refusal.detail})
                return ({"accepted": False, "guard_id": self.guard_id,
                         "reason": refusal.reason,
                         "detail": refusal.detail}, True)
        return self._witnessed_transact(transact, now)

    def escrow_distribution(self, request, *, now):
        """Pay burns pro-rata in satoshis, each burn exactly once.

        Sats-native by decision: the engine books a cents pool with a
        socialized loss, the escrow holds satoshis, and no document
        fixes the conversion.  Here the rate is fixed at settlement
        (escrow satoshis per cent of obligation), a burn's claim is
        its gross minus the engine's 10 bps redeem fee under the
        engine's exact rule, ceiling in cents (``redeem_fee_cents``:
        floored, a 999-cent burn paid no fee at all, and slicing is
        the holder's free choice here), and the payout is the floor
        of claim times that rate -- so a short escrow haircuts every
        holder alike, redeeming first buys nothing beyond a satoshi
        of rounding, slicing buys less than nothing (the ceiling is
        superadditive and each payout floor shaves again), and the
        fee share plus rounding stays in the escrow as a named
        residual this act never distributes.  The miner fee is
        an external keeper input, not escrow money: early redeemers cannot spend later
        holders' collateral on fees.  Unifying this with the engine
        cents pool is bridge wiring (gap 7), named in the README.
        """
        def work(payload):
            _exact_keys(request, {"vault_id", "burns", "outputs",
                                  "change_sats", "fee_sats",
                                  "fee_input_sats"}, "distribution request")
            record = self._vault(payload, request["vault_id"])
            terms, escrow = record["terms"], record["escrow"]
            _require(escrow is not None, "escrow_not_funded",
                     "no observed settlement, no distribution")
            _require(now < record["escrow_fallback_locktime"]
                     - DISTRIBUTION_MARGIN_SECONDS,
                     "inside_fallback_margin",
                     "distributions stop 7 days before the CLTV "
                     "fallback to the original user; the two spends "
                     "never race")
            burns = request["burns"]
            _require(isinstance(burns, list)
                     and 1 <= len(burns) <= MAX_BURNS_PER_BATCH,
                     "malformed_request", "1..64 burns per batch")
            outputs, gross_total, burn_ids = [], 0, []
            for burn in burns:
                _exact_keys(burn, {"burn_id", "holder_script",
                                   "gross_cents", "signature"}, "burn")
                _hex(burn, "burn_id", 32)
                script = _hex(burn, "holder_script")
                _require(1 <= len(script) <= 64
                         and burn["holder_script"]
                         not in (record["scripts"]["escrow"],
                                 record["scripts"]["vault"]),
                         "bad_holder_script")
                gross = _int(burn, "gross_cents", low=1)
                fields = {"vault_id": terms["vault_id"],
                          "burn_id": burn["burn_id"],
                          "holder_script": burn["holder_script"],
                          "gross_cents": gross}
                _require(bip340.schnorr_verify(
                    self._burn_observer, burn_evidence_digest(fields),
                    _hex(burn, "signature", 64)),
                    "burn_evidence_not_from_pinned_observer",
                    "a burn nobody pinned attested pays nobody")
                _require(burn["burn_id"] not in escrow["burned_ids"]
                         and burn["burn_id"] not in burn_ids,
                         "burn_evidence_reused",
                         "single-use durably: a restart, a second batch "
                         "or a duplicate in this one re-pays nothing")
                claim = gross - redeem_fee_cents(gross)
                payout = (claim * escrow["total_sats"]
                          // escrow["obligation_cents"])
                _require(payout > P2TR_DUST_SATS, "dust_payout",
                         "accumulate the claim; dust does not relay")
                outputs.append({"burn_id": burn["burn_id"],
                                "script": burn["holder_script"],
                                "sats": payout})
                burn_ids.append(burn["burn_id"])
                gross_total += gross
            _require(gross_total <= escrow["remaining_cents"],
                     "burns_exceed_obligation")
            outputs.sort(key=lambda o: o["burn_id"])
            _require(request["outputs"] == outputs,
                     "distribution_outputs_mismatch",
                     f"pro-rata at the settlement rate is {outputs}")
            change = escrow["current_sats"] - sum(o["sats"] for o in outputs)
            _require(request["change_sats"] == change and change >= 0,
                     "distribution_change_mismatch",
                     "change returns to the escrow to the satoshi")
            _require(change == 0 or change > P2TR_DUST_SATS, "dust_change")
            fee = _int(request, "fee_sats", low=1)
            _require(request["fee_input_sats"] == fee,
                     "fee_not_external",
                     "the miner fee is a keeper input equal to the fee, "
                     "never escrow collateral")
            body = {"vault_id": terms["vault_id"], "outputs": outputs,
                    "change_sats": change,
                    "change_script": record["scripts"]["escrow"],
                    "fee_sats": fee, "gross_cents": gross_total,
                    "escrow_total_sats": escrow["total_sats"],
                    "obligation_cents": escrow["obligation_cents"]}
            def apply(p):
                kept = p["vaults"][terms["vault_id"]]["escrow"]
                kept["current_sats"] = change
                kept["remaining_cents"] -= gross_total
                kept["burned_ids"] = sorted(kept["burned_ids"] + burn_ids)
            return body, apply
        return self._run("escrow_distribution", now, work)


class LegacyUnbufferedGuardNode(GuardNode):
    """The unbuffered guard as a historical proof, and nothing else.

    This is the node the unbuffered tests, the seven-guard emulation
    and the demo run on: deterministic test keys, labelled emulation,
    the arithmetic and refusal policy of a form the council refused
    at funding (``funding/UNBUFFERED_DECISION.md``) and this module
    retired at the guard.  It is not reachable from the policy --
    ``BufferedGuardNode`` and the bare base refuse every act in
    ``UNBUFFERED_ACTS`` -- nothing it signs is accepted by funding,
    the engine or the buffered guard, and wiring it to a real key
    would be re-adopting the retired form, a policy decision no
    caller gets to make by choosing a class name quietly: the name
    says what it is.
    """

    _legacy_unbuffered_proof = True

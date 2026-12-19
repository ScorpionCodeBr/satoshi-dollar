"""Attestation v3: Round 0 evidence inside the signed bytes.

Remediation wiring for B-07/AUD-02 (price consensus), B-09/AUD-04
(no fallback tier), B-03 (authenticated entry price) and AUD-08
(maturity stress window, 180-second stress freshness).

What changes against v2, and why each change is in the format rather
than in a runbook:

* **Two tier keys.**  ``oracle_set_id`` v3 commits normal 5-of-7 and
  stress 6-of-7 and nothing else.  There is no 4-of-7 key for a
  vault to be funded under, which is the only version of "remove the
  fallback" that Bitcoin can see.
* **``session_id`` and ``evidence_root`` are signed fields.**  The
  price is not a bare number a coordinator supplied: it is the lower
  median of the signed proposals the root commits to
  (``price_consensus.py``), and the signer here refuses to sign
  without a quorum certificate of acceptances of that exact root.
* **``entry`` attestations.**  B-03 was that both parties "fetch P0"
  and the terms named an oracle set of their own choosing, so a
  colluding pair could declare P0 ten times the market (collateral
  C = M/P0 shrinks tenfold, M mints in full) or register seven keys
  of their own as the oracle set.  ``verify_entry_price`` is the
  check an activator runs: the attestation must verify under the
  *pinned canonical* set, name this vault, be fresh at funding, and
  carry a price P0 matches -- exactly, by default.  A band is
  available as an explicit parameter because funding takes time, but
  it is a stated number of basis points, and every basis point of it
  is collateral the pair may shave.
* **Sources are the quorum's common venues**, not a claimed list.

Honest limits: ``sign_attestation_v3`` here is the in-process path;
the distributed path is ``round0_transport.py``, which carries
Round 0 proposals, acceptances and these v3 fields over the
authenticated channels of ``auth_transport.py`` in labelled local
emulation (its limits are stated there).  Canonical-set pinning is
only as real as
whoever pins it: this module verifies against keys the caller
supplies, and a contract/ledger that accepts caller-chosen keys
reopens B-03 no matter what is written here.  Pure-Python crypto,
not constant-time, not audited.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import bip340  # noqa: E402
import frost  # noqa: E402
import price_consensus  # noqa: E402
import threshold_policy  # noqa: E402

__all__ = [
    "AttestationV3Error", "EntryVerdict", "TIER_ORDER_V3",
    "tier_oracle_set_id_v3", "canonical_message_v3",
    "unsigned_attestation_v3", "message_hash_v3",
    "sign_attestation_v3", "verify_attestation_v3", "verify_entry_price",
]

TIER_ORDER_V3 = ("normal", "stress")
ORACLE_SET_ID_TAG_V3 = "SATD-ORACLE-SET/v3"


class AttestationV3Error(ValueError):
    """Nothing was signed."""


@dataclass(frozen=True)
class EntryVerdict:
    accepted: bool
    reason: str
    detail: str = ""


def tier_oracle_set_id_v3(tier_pubkeys):
    """Commitment to the two v3 tier keys, thresholds and set size.

    Same fixed-position discipline as v2, one tier shorter -- and a
    mapping that still carries ``fallback`` is refused rather than
    ignored, so a v2 key set cannot be passed in by habit.
    """
    if not isinstance(tier_pubkeys, dict) \
            or set(tier_pubkeys) != set(TIER_ORDER_V3):
        raise AttestationV3Error(
            f"v3 tier_pubkeys must be exactly {list(TIER_ORDER_V3)}; "
            "a fallback key is not ignored, it is refused")
    preimage = bytearray(ORACLE_SET_ID_TAG_V3.encode("ascii") + b"\x00")
    seen = set()
    for tier in TIER_ORDER_V3:
        pubkey = tier_pubkeys[tier]
        if not isinstance(pubkey, bytes) or len(pubkey) != 32 \
                or bip340._lift_x(int.from_bytes(pubkey, "big")) is None:
            raise AttestationV3Error(f"{tier} pubkey is not a valid x-only point")
        if pubkey in seen:
            raise AttestationV3Error("tier pubkeys must be distinct")
        seen.add(pubkey)
        preimage += tier.encode("ascii") + b"\x00"
        preimage += bytes((threshold_policy.V3_TIER_THRESHOLDS[tier],
                           threshold_policy.ORACLE_COUNT))
        preimage += pubkey
    return hashlib.sha256(bytes(preimage)).digest()


def canonical_message_v3(attestation):
    unsigned = {k: v for k, v in attestation.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True,
                      separators=(",", ":")).encode()


def message_hash_v3(attestation):
    """The 32 bytes a v3 FROST session signs, unsigned fields only."""
    return hashlib.sha256(canonical_message_v3(attestation)).digest()


_message_hash = message_hash_v3


def unsigned_attestation_v3(*, tier, tier_pubkeys, vault_id,
                            attestation_type, consensus, acceptances,
                            identity_pubkeys, breaker_active, now,
                            verified=None):
    """The exact v3 fields a signer may sign, or refusal.

    The price, window, sources, session and root all come from the
    consensus result -- there is no price parameter to disagree with
    it -- the quorum certificate is verified first, and policy is
    checked before any partial exists.  Split out of the in-process
    signer so the distributed transport (``round0_transport.py``)
    derives byte-identical fields on every participant instead of
    re-implementing the construction and drifting from it.
    """
    if tier not in TIER_ORDER_V3:
        raise AttestationV3Error(f"unknown v3 tier {tier!r}")
    threshold = threshold_policy.V3_TIER_THRESHOLDS[tier]
    set_id = tier_oracle_set_id_v3(tier_pubkeys).hex()
    expected_session = price_consensus.session_id_for(
        oracle_set_id=set_id, vault_id=vault_id,
        attestation_type=attestation_type, tier=tier,
        twap_start=consensus.twap_start, twap_end=consensus.twap_end)
    if consensus.session_id != expected_session:
        raise AttestationV3Error(
            "consensus session does not bind this set/vault/type/tier/window")
    # The certificate is judged in full here even when the caller
    # judged it a line earlier; ``verified`` (the actor's own
    # bounded signature memo) only spares the pure BIP340 answers
    # for exact inputs already verified, never the judgment.
    price_consensus.verify_quorum_certificate(
        acceptances, result=consensus, identity_pubkeys=identity_pubkeys,
        threshold=threshold, verified=verified)
    unsigned = {
        "version": 3, "oracle_set_id": set_id, "vault_id": vault_id,
        "attestation_type": attestation_type, "threshold_tier": tier,
        "price_usd_cents": consensus.price_usd_cents,
        "twap_window_seconds": consensus.twap_end - consensus.twap_start,
        "twap_start": consensus.twap_start, "twap_end": consensus.twap_end,
        "sources": list(consensus.sources),
        "session_id": consensus.session_id,
        "evidence_root": consensus.evidence_root,
    }
    # Policy before partials: a signer never produces what the
    # verifier would refuse.  The placeholder signature is shape only.
    verdict = threshold_policy.validate_attestation_v3(
        {**unsigned, "signature": "00" * 64},
        breaker_active=breaker_active, now=now)
    if not verdict.accepted:
        raise AttestationV3Error(f"policy refuses: {verdict.reason} {verdict.detail}")
    return unsigned


def sign_attestation_v3(*, tier, setup, signer_ids, tier_pubkeys, vault_id,
                        attestation_type, consensus, acceptances,
                        identity_pubkeys, breaker_active, now,
                        nonce_pairs=None):
    """FROST-sign a Round 0 result in process, or refuse first.

    The distributed path is ``round0_transport.py``; both derive the
    unsigned fields through :func:`unsigned_attestation_v3`.
    """
    unsigned = unsigned_attestation_v3(
        tier=tier, tier_pubkeys=tier_pubkeys, vault_id=vault_id,
        attestation_type=attestation_type, consensus=consensus,
        acceptances=acceptances, identity_pubkeys=identity_pubkeys,
        breaker_active=breaker_active, now=now)
    signature = frost.threshold_sign(setup, signer_ids,
                                     _message_hash(unsigned),
                                     nonce_pairs=nonce_pairs)
    return {**unsigned, "signature": signature.hex()}


def verify_attestation_v3(attestation, *, tier_pubkeys, breaker_active,
                          now, expected_vault_id=None):
    """Policy, pinned set, session binding, and the tier signature."""
    verdict = threshold_policy.validate_attestation_v3(
        attestation, breaker_active=breaker_active, now=now)
    if not verdict.accepted:
        return verdict

    def reject(reason, detail=""):
        return threshold_policy.Verdict(
            False, reason, tier=verdict.tier,
            required_threshold=verdict.required_threshold,
            cet_grid_tier=None, detail=detail)

    if attestation["oracle_set_id"] != tier_oracle_set_id_v3(tier_pubkeys).hex():
        return reject("oracle_set_not_pinned",
                      "the attestation names another oracle set than "
                      "the pinned canonical one")
    if expected_vault_id is not None and attestation["vault_id"] != expected_vault_id:
        return reject("vault_mismatch")
    if attestation["session_id"] != price_consensus.session_id_for(
            oracle_set_id=attestation["oracle_set_id"],
            vault_id=attestation["vault_id"],
            attestation_type=attestation["attestation_type"],
            tier=attestation["threshold_tier"],
            twap_start=attestation["twap_start"],
            twap_end=attestation["twap_end"]):
        return reject("session_binding_mismatch",
                      "the evidence root belongs to another session")
    if not bip340.schnorr_verify(tier_pubkeys[attestation["threshold_tier"]],
                                 _message_hash(attestation),
                                 bytes.fromhex(attestation["signature"])):
        return reject("signature_does_not_verify_under_tier_key")
    return verdict


def verify_entry_price(attestation, *, tier_pubkeys, vault_id, p0_cents,
                       funding_at, breaker_active=False, band_bps=0):
    """B-03: may a vault activate at this P0, at this funding time?

    Exact by default.  ``band_bps`` widens it only when a caller
    states the number, and the verdict says what was allowed.
    """
    if not isinstance(p0_cents, int) or isinstance(p0_cents, bool) \
            or p0_cents <= 0:
        raise AttestationV3Error("p0_cents must be a positive integer")
    if not isinstance(band_bps, int) or isinstance(band_bps, bool) \
            or not 0 <= band_bps <= 100:
        raise AttestationV3Error(
            "band_bps must be 0..100; a wider entry band is a "
            "collateral discount, not a tolerance")
    if not isinstance(attestation, dict) \
            or attestation.get("attestation_type") != "entry":
        return EntryVerdict(False, "not_an_entry_attestation")
    verdict = verify_attestation_v3(
        attestation, tier_pubkeys=tier_pubkeys,
        breaker_active=breaker_active, now=funding_at,
        expected_vault_id=vault_id)
    if not verdict.accepted:
        return EntryVerdict(False, verdict.reason, verdict.detail)
    attested = attestation["price_usd_cents"]
    if abs(p0_cents - attested) * 10000 > band_bps * attested:
        return EntryVerdict(
            False, "p0_outside_attested_band",
            f"P0 {p0_cents} cents against attested {attested} cents, "
            f"band {band_bps} bps; an inflated P0 is unbacked mint")
    return EntryVerdict(True, "entry_price_authenticated",
                        f"P0 within {band_bps} bps of the pinned set's "
                        "Round 0 price, fresh at funding")

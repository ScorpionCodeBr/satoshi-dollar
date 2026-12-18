"""Seven guards, one threshold, in labelled local emulation.

Historical proof, since 2026-12-18: the unbuffered form this
emulation walks end to end was refused at funding and retired at
the guard, so its nodes are
:class:`guard_policy.LegacyUnbufferedGuardNode` -- test keys,
never wired, nothing here signs for the policy, whose node is
``buffered_guard.BufferedGuardNode`` and refuses every act below.
The fixture builders still serve the buffered tests their keys,
attestations and honest-request shapes.

What this is: seven legacy guard instances in one
process, each with its own key and its own durable state directory,
and a coordinator that asks the online guards, verifies every
BIP 340 signature under the pinned guard key, refuses to count
signatures over divergent statements, and calls an act approved
only at five of seven.  What it is not: a network.  There is no
transport, discovery, retry or timeout policy, no process or
machine boundary, and no operator -- deterministic test keys play
every role, the tier keys are single test secrets where the real
design has FROST group keys (the verification path a guard runs is
the same BIP 340 check either way), bundle adaptor signatures are
distinct synthetic bytes because cryptographic adaptor verification
is Rust wiring, and settlement/burn evidence is signed by pinned
observer test keys because the bridge (gap 7) does not exist.

The fixture builders below construct honest requests the way a
keeper would; the tests mutate them into attacks and judge the
numbers against independent arithmetic, not against these helpers.

Test keys only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "coverage", _HERE.parent / "frost",
              _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import attestation_v3  # noqa: E402
import bip340  # noqa: E402
import combined_coverage  # noqa: E402
import guard_policy  # noqa: E402
import price_consensus  # noqa: E402
import taproot_scripts  # noqa: E402
import threshold_policy  # noqa: E402

__all__ = ["TestWorld", "GuardEmulation", "CREATED", "P0_CENTS",
           "MINT_CENTS"]

CREATED = 1_800_000_000        # divisible by 3600: candle-aligned
P0_CENTS = 9_000_000           # $90,000
MINT_CENTS = 1_000_000         # $10,000 canonical vault
CET_FEE_SATS = 7_040           # 20 sats/vB at the measured 352 vB


def _secret(n):
    return n.to_bytes(32, "big")


class TestWorld:
    """Deterministic test keys for every role, and honest requests."""

    def __init__(self):
        self.guard_secrets = {i: _secret(10 + i) for i in range(1, 8)}
        self.guard_xonly = tuple(
            bip340.pubkey_from_secret(self.guard_secrets[i])
            for i in range(1, 8))
        self.tier_secrets = {"normal": _secret(21), "stress": _secret(22)}
        self.tier_pubkeys = {tier: bip340.pubkey_from_secret(secret)
                             for tier, secret in self.tier_secrets.items()}
        self.chain_secret, self.burn_secret = _secret(31), _secret(32)
        self.chain_observer = bip340.pubkey_from_secret(self.chain_secret)
        self.burn_observer = bip340.pubkey_from_secret(self.burn_secret)

    def guard(self, guard_id, state_path):
        # The legacy proof node by name: see the module docstring.
        return guard_policy.LegacyUnbufferedGuardNode(
            guard_id, self.guard_secrets[guard_id], state_path,
            guard_xonly=self.guard_xonly, tier_pubkeys=self.tier_pubkeys,
            chain_observer_xonly=self.chain_observer,
            burn_observer_xonly=self.burn_observer)

    # -- attestations -----------------------------------------------------
    def attestation(self, vault_id, kind, price_cents, twap_end, *,
                    tier="normal", window=3600, secret=None):
        set_id = attestation_v3.tier_oracle_set_id_v3(
            self.tier_pubkeys).hex()
        unsigned = {
            "version": 3, "oracle_set_id": set_id, "vault_id": vault_id,
            "attestation_type": kind, "threshold_tier": tier,
            "price_usd_cents": price_cents,
            "twap_window_seconds": window,
            "twap_start": twap_end - window, "twap_end": twap_end,
            "sources": sorted(threshold_policy.KNOWN_SOURCES)[:3],
            "session_id": price_consensus.session_id_for(
                oracle_set_id=set_id, vault_id=vault_id,
                attestation_type=kind, tier=tier,
                twap_start=twap_end - window, twap_end=twap_end),
            "evidence_root": hashlib.sha256(
                f"test-evidence:{vault_id}:{kind}:{twap_end}".encode()
            ).hexdigest(),
        }
        signature = bip340.schnorr_sign(
            secret or self.tier_secrets[tier],
            attestation_v3.message_hash_v3(unsigned))
        return {**unsigned, "signature": signature.hex()}

    def price_attestation(self, vault_id, price_cents, now, *,
                          kind="roll_check", **kwargs):
        return self.attestation(vault_id, kind, price_cents,
                                now // 60 * 60, **kwargs)

    # -- honest requests ----------------------------------------------------
    def setup_request(self, *, user=41, hp=42, p0_cents=P0_CENTS,
                      mint_cents=MINT_CENTS, created_at=CREATED,
                      cet_fee_sats=CET_FEE_SATS, entry_price=None):
        user_pk = bip340.compressed_pubkey(_secret(user))
        hp_pk = bip340.compressed_pubkey(_secret(hp))
        terms = guard_policy.derive_terms(
            user_pk, hp_pk, p0_cents, mint_cents, created_at)
        fallback = (terms["maturity"]
                    + guard_policy.ESCROW_FALLBACK_AFTER_MATURITY_SECONDS)
        return {
            "terms": terms,
            "scripts": {
                "vault": taproot_scripts.vault_script(
                    self.guard_xonly, user_pk, hp_pk).hex(),
                "escrow": taproot_scripts.escrow_script(
                    self.guard_xonly, user_pk, fallback).hex(),
                "hp": taproot_scripts.hp_payout_script(hp_pk).hex()},
            "cet_fee_sats": cet_fee_sats,
            "refund_updates": guard_policy.REFUND_UPDATES,
            "escrow_fallback_locktime": fallback,
            "entry_attestation": self.attestation(
                terms["vault_id"], "entry",
                p0_cents if entry_price is None else entry_price,
                created_at),
        }

    @staticmethod
    def bundle_entries(vault_id, guard_set=(1, 2, 3, 4, 5)):
        """The whole committed set, synthetic distinct bytes.

        Structural completeness is real (21 subsets x 603 outcomes,
        unique points); the adaptor signatures are labelled synthetic
        because cryptographic verification is the Rust gate.
        """
        entries = []
        for subset, index in combined_coverage.expected_entries():
            seed = f"{vault_id}:{subset}:{index}".encode()
            point = b"\x02" + hashlib.sha256(b"point:" + seed).digest()
            signatures = tuple(
                hashlib.sha256(b"sig:%d:" % g + seed).digest()
                + hashlib.sha256(b"sig2:%d:" % g + seed).digest() + b"\x00"
                for g in guard_set)
            entries.append(combined_coverage.BundleEntry(
                subset=subset, outcome_index=index, adaptor_point=point,
                guard_ids=tuple(guard_set), guard_signatures=signatures))
        return entries

    def refund_request(self, setup, slot, price_cents, now, *,
                       fee_sats=7_040, **attestation_kwargs):
        terms = setup["terms"]
        clamped = min(max(price_cents,
                          (terms["p0_cents"] * 5_000 + 5_000) // 10_000),
                      (terms["p0_cents"] * 80_000 + 5_000) // 10_000)
        return {
            "vault_id": terms["vault_id"], "slot": slot,
            "attestation": self.price_attestation(
                terms["vault_id"], price_cents, now, **attestation_kwargs),
            "fee_sats": fee_sats,
            "outputs": guard_policy.split_outputs(
                terms, *guard_policy.settle_sats(terms, clamped), fee_sats),
            "locktime": guard_policy.refund_schedule(
                terms["maturity"])[slot],
        }

    def roll_request(self, old_setup, price_cents, now, *, fee_sats=7_940,
                     user=43, hp=44, kind="roll_check"):
        """Honest roll: successor at the attested price, same mint."""
        old = old_setup["terms"]
        new_setup = self.setup_request(
            user=user, hp=hp, p0_cents=price_cents,
            mint_cents=old["mint_cents"], created_at=now // 60 * 60)
        new = new_setup["terms"]
        _user_leg, hp_leg = guard_policy.settle_sats(old, price_cents)
        excess = hp_leg - new["collateral_sats"]
        if excess >= fee_sats:
            topup, change = 0, excess - fee_sats
        else:
            topup, change = fee_sats - excess, 0
        return {
            "old_vault_id": old["vault_id"],
            "price_attestation": self.price_attestation(
                old["vault_id"], price_cents, now, kind=kind),
            "new_setup": new_setup,
            "new_bundle_entries": self.bundle_entries(new["vault_id"]),
            "new_vault_sats": 2 * new["collateral_sats"],
            "hp_change_sats": change,
            "hp_change_script": old_setup["scripts"]["hp"],
            "topup_sats": topup, "fee_sats": fee_sats,
        }

    # -- observer evidence (gap 7 seam) -------------------------------------
    def settlement_evidence(self, setup, *, outcome_index=None, slot=None,
                            obligation_cents=None, escrow_sats=None,
                            confirmations=6, secret=None):
        terms = setup["terms"]
        if outcome_index is not None:
            source = {"kind": "cet", "outcome_index": outcome_index}
            outcome = combined_coverage.outcomes()[outcome_index]
            price = (terms["p0_cents"] * outcome.price_bps + 5_000) // 10_000
            expected = guard_policy.split_outputs(
                terms, *guard_policy.settle_sats(terms, price),
                setup["cet_fee_sats"])["escrow_sats"]
        else:
            source = {"kind": "refund", "slot": slot}
            expected = escrow_sats
        fields = {
            "vault_id": terms["vault_id"], "source": source,
            "escrow_sats": expected if escrow_sats is None else escrow_sats,
            "obligation_cents": (terms["mint_cents"]
                                 if obligation_cents is None
                                 else obligation_cents),
            "txid": hashlib.sha256(
                f"test-tx:{terms['vault_id']}:{source}".encode()).hexdigest(),
            "confirmations": confirmations}
        return {**fields, "signature": bip340.schnorr_sign(
            secret or self.chain_secret,
            guard_policy.settlement_evidence_digest(fields)).hex()}

    def burn(self, vault_id, label, gross_cents, *, holder=51, secret=None):
        script = taproot_scripts.p2tr_script(
            bip340.pubkey_from_secret(_secret(holder))).hex()
        fields = {"vault_id": vault_id,
                  "burn_id": hashlib.sha256(
                      f"test-burn:{label}".encode()).hexdigest(),
                  "holder_script": script, "gross_cents": gross_cents}
        return {"burn_id": fields["burn_id"], "holder_script": script,
                "gross_cents": gross_cents,
                "signature": bip340.schnorr_sign(
                    secret or self.burn_secret,
                    guard_policy.burn_evidence_digest(fields)).hex()}

    @staticmethod
    def distribution_request(vault_id, burns, *, total_sats,
                             obligation_cents, current_sats, fee_sats=5_080):
        outputs = []
        for burn in burns:
            # The guard's (and the engine's) ceiling-in-cents fee: a
            # keeper building the old floored claim is refused, which
            # the tests execute rather than assume.
            claim = (burn["gross_cents"]
                     - guard_policy.redeem_fee_cents(burn["gross_cents"]))
            outputs.append({
                "burn_id": burn["burn_id"], "script": burn["holder_script"],
                "sats": claim * total_sats // obligation_cents})
        outputs.sort(key=lambda o: o["burn_id"])
        return {"vault_id": vault_id, "burns": list(burns),
                "outputs": outputs,
                "change_sats": current_sats - sum(o["sats"] for o in outputs),
                "fee_sats": fee_sats, "fee_input_sats": fee_sats}


class GuardEmulation:
    """Ask the online guards; five valid signatures over one statement."""

    def __init__(self, world, root):
        self.world = world
        self.root = Path(root)
        self.nodes = {i: world.guard(i, self.root / f"guard-{i}.json")
                      for i in range(1, 8)}

    def restart(self, guard_id):
        """A fresh node over the same durable state: memory, not amnesia."""
        self.nodes[guard_id] = self.world.guard(
            guard_id, self.root / f"guard-{guard_id}.json")
        return self.nodes[guard_id]

    def collect(self, act, request, *, now, breaker_active=False,
                online=range(1, 8)):
        signed, refusals = [], []
        for guard_id in online:
            method = getattr(self.nodes[guard_id], act)
            if act in ("setup_bundle", "escrow_distribution"):
                result = method(request, now=now)
            else:
                result = method(request, now=now,
                                breaker_active=breaker_active)
            (signed if result["signed"] else refusals).append(result)
        statements = {guard_policy.statement_digest(r["statement"]).hex()
                      for r in signed}
        valid = []
        for result in signed:
            if bip340.schnorr_verify(
                    self.world.guard_xonly[result["guard_id"] - 1],
                    guard_policy.statement_digest(result["statement"]),
                    bytes.fromhex(result["signature"])):
                valid.append(result)
        approved = (len(valid) >= guard_policy.GUARD_THRESHOLD
                    and len(statements) == 1)
        return {"act": act, "approved": approved,
                "signatures": valid, "refusals": refusals,
                "statement": valid[0]["statement"] if valid else None,
                "divergent_statements": len(statements)}

    def observe(self, evidence, *, now, online=range(1, 8)):
        return [self.nodes[i].observe_settlement(evidence, now=now)
                for i in online]

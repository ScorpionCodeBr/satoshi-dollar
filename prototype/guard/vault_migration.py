"""Vault migration at a guard-set rotation: mechanism, in emulation.

``guard_set_rotation.py`` named its residue plainly: existing vault
scripts pin the old 5-of-7 on chain, rotating the service keys moves
no coins, and "vault migration and the old keys' on-chain tail are
designed nowhere yet".  This module is that design, executable in
labelled emulation.  Who chooses a successor, and recovery below
quorum, stay the author's open decisions: below five old guards
every act here is refused by name, with no flag, no override and no
recovery path, because code that invented one would be taking that
decision.

What the scripts actually allow decides the shape, and it is not
"the guards move the vaults".  The vault leaf
(``taproot_scripts.guarded_leaf``) is >=5 guards *and* the user
*and* the hedge provider, so no guard quorum, old or new, can move
a live vault alone; the escrow leaves are 5-of-7 guards, or the
CLTV fallback to the original party 180 days after maturity.  So
the two coin kinds have opposite tails, and the mechanism treats
them oppositely:

- **Vaults drain, they are not re-locked early.**  A vault lives
  seven days (``MATURITY_SECONDS``), rolls before the refund era
  (maturity + 7 days) or settles through transactions pre-signed
  at setup.  An early same-terms re-lock would spend the funding
  outpoint every one of the 603 CETs and the refund slots were
  signed over, and would stand only with a whole new bundle
  verified first -- a large new danger bought to shorten a tail
  that is at most fourteen days of live vault.  Council decision,
  recorded here: no early re-lock.  At the natural cooperative
  roll the successor vault and the old HP-leg escrow are built
  under the *current* set (a live transaction chooses its
  destinations; only the pre-signed CETs are stuck with the old
  scripts), signed by five old guards and both parties, which is
  exactly what the old leaf demands.  A vault whose parties will
  not roll settles instead, and settlement honestly creates
  *old-set* escrows, because the CET bytes were fixed at setup.
- **Escrows are swept.**  The 180-day fallback is the real tail,
  and the guard leaf needs nobody else: five old guards migrate an
  escrow to the current set at any time outside the fallback
  margin, preserving the satoshis exactly (the fee is a declared
  top-up, never shaved off holders), the party and the original
  fallback locktime -- migration never resets the 180-day clock
  the party was promised.  Distribution and the fallback claim
  are the other two exits, on the existing policy clocks
  (distributions and migration stop 7 days before the fallback,
  so a guard spend and the CLTV spend never race; inside that
  margin the coin waits, which is the distribution policy's own
  gap, stated not hidden).

The overlap window is therefore bounded by clocks already in
policy, conditional on somebody broadcasting: live old vaults end
by maturity + 7 days at the latest roll, or in settlement; old
escrows end when swept, distributed, or claimed at the fallback.
Coins do not move themselves -- a keeper-dead, party-dead escrow
inside its margin, or one nobody ever claims, keeps its epoch
unretired forever, and retirement below refuses to fake zero.

Completeness, the hard part of "zero old vaults".  One guard's
store cannot prove it: a vault needed five guard signatures at
setup, so two guards may never have seen it.  The inventory of an
old epoch is therefore signed by at least five guards *of that
epoch* -- any five attesters and any vault's five setup signers
overlap in at least three seats of seven, so a vault every honest
attester lists what they signed cannot be missing -- and the same
five signatures prove the old quorum was alive when the overlap
opened, whatever seats the rotation changed.  That last point is
load-bearing: a rotation may change more than two seats (five
authorizers can install seven fresh keys), after which the
unchanged seats alone are below the old threshold and the old
coins spend only through retained retiring keys.  The inventory
quorum is where that is proved or refused, before anyone relies
on it; a key lost *during* the overlap can still strand what is
left, and below quorum from there is the author's decision, not
a path here.  Honest attesters are an assumption, named: five
colluding old guards can sign a short inventory, which is the
threshold itself, and a chain scan for scripts whose parties are
known is the observer's corroboration, not this emulation's.

Accounting.  Every coin is an outpoint with its script re-derived
from its epoch's set, the parties and the fallback -- a declared
script is never believed -- and every event is a receipt chained
to the previous one, conserving satoshis exactly:
inputs + top-up = created + exited + fee, per event and in total.
An outpoint, once created, is live or spent, never both, never
reused; a second migration of one coin meets a spent outpoint by
name.  New births enter only under the current epoch, so the
overlap cannot grow from the service side; it grows in exactly
one honest place, a settling vault becoming old escrows.
Retirement of an epoch is a receipt signed by five current
guards, refused while one coin of that epoch lives, and refused
for an epoch whose inventory was never attested -- zero of an
unlisted set proves nothing.

Named seams and limits, never faked.  Labelled emulation: policy
statements signed with BIP 340, not tapscript sighashes; no
transaction bytes are built here, so this proves the state
machine, the clocks, the quorums and the conservation, not that a
node relays anything (the regtest rehearsal is the wiring
round's).  Roll amounts are conserved and capped here, but
re-deriving them from an attested price is ``buffered_guard.py``'s
act, and wiring the two -- old guards signing a roll whose
successor bundle the current set verified -- is still the named
residue (the custodied decision-memory half, where a retiring
key's service boundary has already passed, is
``custodied_migration.py``): migration signatures here
are domain-separated from service heads, and code cannot constrain
what whoever holds a retained old key signs elsewhere.  Trigger
rolls before maturity are not claimed (the attested-price trigger
is the buffered guard's check; here the window is maturity to the
refund era).  Settlement is the pinned chain observer's
attestation, the existing seam, not inclusion verification.
Births are recorded, not proved funded, and a declared top-up,
change or exit is conserved satoshis, not a proved input or
output -- transaction bytes are the wiring round's.  The same pair rolls a
vault here; a successor with a different hedge provider is the
roll policy's question.  One process, labelled test keys, no
operators, no mainnet, no real funds.
"""

from __future__ import annotations

import copy
import hashlib

import guard_policy as gp   # puts satd-oracle on the path
import bip340
import guard_set_rotation as gsr
import taproot_scripts

__all__ = ["MigrationLedger", "coin_script", "event_digest",
           "inventory_digest", "MAX_COINS_PER_INVENTORY",
           "COIN_KINDS"]

#: Coins one epoch inventory may carry.  Each coin's script is
#: re-derived (pure-Python Taproot, measured in SPEED.md), so the
#: count is refused before any derivation: an inventory priced by
#: whoever submits it is a denial of service wearing a list.
#: 4,096 live coins of one epoch is far past any vault count this
#: emulation has measured; a bigger fleet inventories in epochs,
#: not in an unbounded file.
MAX_COINS_PER_INVENTORY = 4_096

COIN_KINDS = ("vault", "holder_escrow", "hp_leg_escrow")
_COIN_FIELDS = {"kind", "epoch", "vault_id", "txid", "vout", "sats",
                "user_pubkey", "hp_pubkey", "maturity",
                "fallback_locktime", "script"}
_INVENTORY_FIELDS = {"format", "version", "epoch", "chain_head",
                     "at", "coins", "signatures"}
_EVENT_FIELDS = {
    "roll_vault": {"kind", "chain_head", "at", "coin", "successor",
                   "hp_leg_escrow", "topup_sats", "change_sats",
                   "fee_sats"},
    "settle_vault": {"kind", "chain_head", "at", "coin",
                     "holder_escrow", "hp_leg_escrow", "exit_sats",
                     "fee_sats"},
    "migrate_escrow": {"kind", "chain_head", "at", "coin",
                       "successor", "topup_sats", "fee_sats"},
    "distribute_escrow": {"kind", "chain_head", "at", "coin",
                          "paid_sats", "topup_sats", "fee_sats"},
    "claim_fallback": {"kind", "chain_head", "at", "coin",
                       "paid_sats", "fee_sats"},
    "retire_epoch": {"kind", "chain_head", "at", "epoch"},
}
_REFUND_ERA_AFTER_MATURITY = 7 * 86_400


def _err(message):
    raise gp.GuardError(message)


def _is_signature(value):
    return isinstance(value, str) and len(value) == 128 and all(
        c in "0123456789abcdef" for c in value)


def event_digest(body):
    """The 32 bytes an event's signers sign; own domain, always."""
    return gp._digest("SATD-GUARD-VAULT-MIGRATION-EVENT-v1", body)


def inventory_digest(body):
    return gp._digest("SATD-GUARD-VAULT-MIGRATION-INVENTORY-v1", body)


def coin_script(guard_set, kind, user_pubkey, hp_pubkey,
                fallback_locktime):
    """The script a coin of this kind must carry, re-derived."""
    keys = tuple(bytes.fromhex(k) for k in guard_set)
    try:
        if kind == "vault":
            return taproot_scripts.vault_script(
                keys, bytes.fromhex(user_pubkey),
                bytes.fromhex(hp_pubkey)).hex()
        party = user_pubkey if kind == "holder_escrow" else hp_pubkey
        return taproot_scripts.escrow_script(
            keys, bytes.fromhex(party), fallback_locktime).hex()
    except (taproot_scripts.ScriptError, ValueError) as exc:
        _err(f"no guarded script can be derived for this coin: {exc}")


def _outpoint(coin):
    return f"{coin['txid']}:{coin['vout']}"


class MigrationLedger:
    """One rotation chain, its old coins, and the drain, in memory.

    ``certificates`` are verified whole through
    ``guard_set_rotation`` -- a ledger over an unverified chain
    would migrate coins to a set nobody authorized.  The current
    epoch is the chain's last; coins of any earlier epoch migrate
    straight to it, never through an intermediate set.  The pinned
    chain observer is the settlement seam ``guard_policy.py``
    already names.
    """

    def __init__(self, genesis_set, certificates, *,
                 chain_observer_xonly):
        self.sets = gsr.verify_rotation_chain(genesis_set,
                                              certificates)
        if len(self.sets) < 2:
            _err("no rotation stands on this chain; there is no old "
                 "set whose coins could migrate")
        observer = chain_observer_xonly
        if isinstance(observer, (bytes, bytearray)):
            observer = bytes(observer).hex()
        if not gp._is_hex64(observer) or bip340._lift_x(
                int(observer, 16)) is None:
            _err("the pinned chain observer is not an x-only curve "
                 "point")
        self.observer = observer
        self.chain_head = gp._digest(
            "SATD-GUARD-VAULT-MIGRATION-CHAIN-v1", self.sets).hex()
        self.coins = {}          # outpoint -> live coin
        self.spent = {}          # outpoint -> coin, forever
        self.inventories = {}    # epoch -> attested body
        self.retired = {}        # epoch -> receipt digest
        self.receipts = []
        self.totals = {"initial_sats": 0, "born_sats": 0,
                       "topup_sats": 0, "exited_sats": 0,
                       "fee_sats": 0}

    @property
    def current_epoch(self):
        return len(self.sets) - 1

    # -- coins -----------------------------------------------------

    def _valid_coin(self, coin, check_script=True):
        if not isinstance(coin, dict) or set(coin) != _COIN_FIELDS \
                or coin.get("kind") not in COIN_KINDS \
                or not gp._is_int(coin.get("epoch")) \
                or not 0 <= coin["epoch"] <= self.current_epoch \
                or not gp._is_hex64(coin.get("vault_id")) \
                or not gp._is_hex64(coin.get("txid")) \
                or not gp._is_int(coin.get("vout")) \
                or not 0 <= coin["vout"] <= 0xFFFF \
                or not gp._is_int(coin.get("sats")) \
                or not gp.P2TR_DUST_SATS < coin["sats"] \
                <= 21_000_000 * gp.SATS_PER_BTC \
                or not gp._is_int(coin.get("maturity")) \
                or not 500_000_000 <= coin["maturity"] \
                <= 0xFFFF_FFFF - gp.ESCROW_FALLBACK_AFTER_MATURITY_SECONDS:
            _err("malformed coin; refusing it whole")
        for field in ("user_pubkey", "hp_pubkey"):
            value = coin[field]
            if not isinstance(value, str) or len(value) != 66 or any(
                    c not in "0123456789abcdef" for c in value):
                _err(f"coin {field} is not a compressed public key")
        if coin["user_pubkey"][2:] == coin["hp_pubkey"][2:]:
            _err("user and HP keys share an x-coordinate; one secret "
                 "controls both parties")
        fallback = (coin["maturity"]
                    + gp.ESCROW_FALLBACK_AFTER_MATURITY_SECONDS)
        if coin["kind"] == "vault":
            if coin["fallback_locktime"] is not None:
                _err("a vault carries no fallback locktime; its "
                     "escrows will, at maturity + 180 days")
        elif coin["fallback_locktime"] != fallback:
            _err("escrow fallback is maturity + 180 days by policy; "
                 "another clock is another promise")
        if not isinstance(coin["script"], str) \
                or len(coin["script"]) != 68:
            _err("coin script is not a P2TR scriptPubKey")
        if not check_script:
            return copy.deepcopy(coin)
        derived = coin_script(self.sets[coin["epoch"]], coin["kind"],
                              coin["user_pubkey"], coin["hp_pubkey"],
                              coin["fallback_locktime"])
        if coin["script"] != derived:
            _err(f"coin script is not the re-derived epoch "
                 f"{coin['epoch']} {coin['kind']} script; a declared "
                 "script is never believed, and a coin of another "
                 "set wearing this epoch is refused here")
        return copy.deepcopy(coin)

    def _names(self):
        return {(c["vault_id"], c["kind"]) for c in self.coins.values()}

    def _admit(self, coin, batch, names):
        # ``names`` is built once by the caller and grown here: a
        # scan of every live coin per admission would price a
        # 4,096-coin inventory quadratically for a set lookup.
        outpoint = _outpoint(coin)
        if outpoint in self.coins or outpoint in self.spent \
                or outpoint in batch:
            _err(f"outpoint {outpoint} already stands live or "
                 "spent; an outpoint is created once, ever")
        named = (coin["vault_id"], coin["kind"])
        if named in names:
            _err(f"a live {coin['kind']} for this vault already "
                 "stands; one vault, one coin of a kind, or the "
                 "accounting counts a ghost")
        names.add(named)
        batch[outpoint] = coin

    # -- signatures --------------------------------------------------

    def _guard_quorum(self, entries, epoch, digest, what):
        """Five distinct guards of one epoch, or a named refusal.

        Count and shape before cryptography; below quorum refused
        by name -- there is no flag in this file to pass instead.
        """
        if not isinstance(entries, list) \
                or len(entries) > gp.GUARD_COUNT \
                or any(not isinstance(e, dict)
                       or set(e) != {"guard_id", "signature"}
                       or not gp._is_int(e.get("guard_id"))
                       or e["guard_id"] not in range(1, gp.GUARD_COUNT + 1)
                       or not _is_signature(e.get("signature"))
                       for e in entries) \
                or [e["guard_id"] for e in entries] != sorted(
                    {e["guard_id"] for e in entries}):
            _err(f"malformed guard signatures for {what}; refusing "
                 "the act whole")
        if len(entries) < gp.GUARD_THRESHOLD:
            _err(f"{what} signed by {len(entries)} of the epoch "
                 f"{epoch} guards, below the threshold "
                 f"{gp.GUARD_THRESHOLD}; below quorum there is no "
                 "mechanism here -- recovery from there is the "
                 "author's open decision, and no flag or override "
                 "in this code takes it")
        for entry in entries:
            if not bip340.schnorr_verify(
                    bytes.fromhex(self.sets[epoch][entry["guard_id"] - 1]),
                    digest, bytes.fromhex(entry["signature"])):
                _err(f"guard {entry['guard_id']}'s signature does "
                     f"not verify under the epoch {epoch} set for "
                     f"{what}; a stale, successor or forged key "
                     "signs nothing here")

    def _one_signature(self, signature, xonly_hex, digest, who):
        if not _is_signature(signature) or not bip340.schnorr_verify(
                bytes.fromhex(xonly_hex), digest,
                bytes.fromhex(signature)):
            _err(f"{who} did not sign this act; refusing it whole")

    # -- inventory and births ----------------------------------------

    def attest_inventory(self, inventory):
        """The old epoch's coins, signed by five of its own guards."""
        if not isinstance(inventory, dict) \
                or set(inventory) != _INVENTORY_FIELDS \
                or inventory.get("format") \
                != "satd-guard-vault-migration-inventory" \
                or inventory.get("version") != 1 \
                or not gp._is_int(inventory.get("epoch")) \
                or not gp._is_int(inventory.get("at")) \
                or inventory["at"] < 0 \
                or not isinstance(inventory.get("coins"), list):
            _err("malformed migration inventory; refusing it whole")
        if len(inventory["coins"]) > MAX_COINS_PER_INVENTORY:
            _err(f"an inventory carries at most "
                 f"{MAX_COINS_PER_INVENTORY} coins; refusing this "
                 "one by its count, before any script is derived")
        epoch = inventory["epoch"]
        if inventory["chain_head"] != self.chain_head:
            _err("inventory stands on another rotation chain; coins "
                 "of a forked or stale history migrate nowhere here")
        if not 0 <= epoch < self.current_epoch:
            _err(f"epoch {epoch} is not an old epoch of this chain; "
                 "the current set's coins need no migration and a "
                 "future set has none")
        if epoch in self.inventories:
            _err(f"epoch {epoch} already stands inventoried; a "
                 "second list is where a coin would hide")
        # Cheap shape for every coin, then the quorum, then -- only
        # for a list five old guards actually signed -- the script
        # derivations: an unauthenticated inventory must not be
        # able to price this process at 4,096 Taproot tweaks.
        shaped = []
        for raw in inventory["coins"]:
            coin = self._valid_coin(raw, check_script=False)
            if coin["epoch"] != epoch:
                _err("inventory carries a coin of another epoch; "
                     "one epoch, one list, one quorum")
            shaped.append(coin)
        body = {k: v for k, v in inventory.items() if k != "signatures"}
        self._guard_quorum(inventory["signatures"], epoch,
                           inventory_digest(body),
                           f"the epoch {epoch} inventory")
        batch, names = {}, self._names()
        for coin in shaped:
            self._admit(self._valid_coin(coin), batch, names)
        self.coins.update(batch)
        self.inventories[epoch] = copy.deepcopy(body)
        self.totals["initial_sats"] += sum(c["sats"]
                                           for c in batch.values())
        return self._receipt({"kind": "inventory", "epoch": epoch,
                              "at": inventory["at"],
                              "coins": len(batch),
                              "sats": sum(c["sats"]
                                          for c in batch.values()),
                              "inventory_digest":
                                  inventory_digest(body).hex()},
                             inventory["signatures"])

    def record_birth(self, coin):
        """A new coin under the current set only.  Recorded, and
        labelled: funded-ness is the funding builder's proof, not
        this ledger's -- what is refused here is a birth that would
        grow the overlap."""
        coin = self._valid_coin(coin)
        if coin["epoch"] != self.current_epoch:
            _err(f"a birth under epoch {coin['epoch']} while the "
                 f"chain stands at {self.current_epoch}; new coins "
                 "are born under the current set or not at all")
        batch = {}
        self._admit(coin, batch, self._names())
        self.coins.update(batch)
        self.totals["born_sats"] += coin["sats"]
        return self._receipt({"kind": "birth", "coin": _outpoint(coin),
                              "sats": coin["sats"]}, [])

    # -- events ------------------------------------------------------

    def prepare(self, event):
        """Validate an event against the live state; return the body
        its signers sign.  ``apply`` validates again: state between
        signing and applying is exactly where a double migration
        would live."""
        if not isinstance(event, dict) \
                or event.get("kind") not in _EVENT_FIELDS:
            _err("unknown migration event; refusing it whole")
        body = copy.deepcopy(event)
        body.setdefault("chain_head", self.chain_head)
        self._validate(body)
        return body

    def _live_old_coin(self, body, kinds):
        outpoint = body["coin"]
        if not isinstance(outpoint, str) or len(outpoint) > 80:
            _err("malformed outpoint; refusing the act whole")
        if outpoint in self.spent:
            _err(f"coin {outpoint} already stands spent; a second "
                 "migration, settlement or claim of one coin is "
                 "refused by name, never re-applied")
        coin = self.coins.get(outpoint)
        if coin is None:
            _err(f"coin {outpoint} stands in no attested inventory; "
                 "unlisted coins migrate nowhere")
        if coin["kind"] not in kinds:
            _err(f"a {coin['kind']} does not take this act")
        if coin["epoch"] >= self.current_epoch:
            _err("a current-epoch coin needs no migration; its "
                 "ordinary roll and distribution are the guard's "
                 "acts, not this ledger's")
        return coin

    def _amounts(self, body, *fields):
        for field in fields:
            if not gp._is_int(body.get(field)) or not 0 <= body[field] \
                    <= 21_000_000 * gp.SATS_PER_BTC:
                _err(f"{field} must be a whole number of satoshis, "
                     "inside the money supply")

    def _fee(self, body, total, bps=gp.LIVE_FEE_CAP_BPS):
        self._amounts(body, "fee_sats")
        cap = total * bps // 10_000
        if not 1 <= body["fee_sats"] <= cap:
            _err(f"fee {body['fee_sats']} sats outside 1..{cap} "
                 f"({bps} bps); an uncapped fee is "
                 "a theft channel to a colluding miner, in "
                 "migration as anywhere")

    def _output(self, spec, fields, what):
        if not isinstance(spec, dict) or set(spec) != set(fields) \
                or not gp._is_hex64(spec.get("txid")) \
                or not gp._is_int(spec.get("vout")) \
                or not 0 <= spec["vout"] <= 0xFFFF:
            _err(f"malformed {what} output; refusing the act whole")
        if "sats" in fields and (not gp._is_int(spec.get("sats"))
                                 or spec["sats"] <= gp.P2TR_DUST_SATS):
            _err(f"{what} at or below dust; a coin no node relays "
                 "is not a migration")
        return spec

    def _created(self, coin, kind, epoch, spec, *, vault_id=None,
                 maturity=None, sats=None):
        maturity = coin["maturity"] if maturity is None else maturity
        fallback = None if kind == "vault" else (
            maturity + gp.ESCROW_FALLBACK_AFTER_MATURITY_SECONDS)
        made = {"kind": kind, "epoch": epoch,
                "vault_id": vault_id or coin["vault_id"],
                "txid": spec["txid"], "vout": spec["vout"],
                "sats": spec.get("sats", sats),
                "user_pubkey": coin["user_pubkey"],
                "hp_pubkey": coin["hp_pubkey"], "maturity": maturity,
                "fallback_locktime": fallback, "script": None}
        made["script"] = coin_script(self.sets[epoch], kind,
                                     made["user_pubkey"],
                                     made["hp_pubkey"], fallback)
        return self._valid_coin(made)

    def _validate(self, body):
        """(coin or None, created coins, exited sats) or a refusal.

        Every clock, cap and conservation check lives here, before
        any signature is verified: a hostile act is refused for its
        shape, never priced by its cryptography.
        """
        kind = body["kind"]
        if set(body) != _EVENT_FIELDS[kind] \
                or not gp._is_int(body.get("at")) or body["at"] < 0:
            _err(f"malformed {kind}; refusing it whole")
        if body["chain_head"] != self.chain_head:
            _err("act stands on another rotation chain; a stale or "
                 "forked history signs nothing here")
        at = body["at"]
        if kind == "retire_epoch":
            epoch = body["epoch"]
            if not gp._is_int(epoch) or epoch not in self.inventories:
                _err("retiring an epoch whose inventory was never "
                     "attested; zero of an unlisted set proves "
                     "nothing")
            if epoch in self.retired:
                _err(f"epoch {epoch} already stands retired")
            live = [c for c in self.coins.values()
                    if c["epoch"] == epoch]
            if live:
                _err(f"{len(live)} coin(s) of epoch {epoch} still "
                     f"live, {sum(c['sats'] for c in live)} sats; "
                     "old keys retire at zero, never at nearly")
            return None, [], 0
        if kind in ("roll_vault", "settle_vault"):
            coin = self._live_old_coin(body, ("vault",))
        else:
            coin = self._live_old_coin(
                body, ("holder_escrow", "hp_leg_escrow"))
        if kind == "claim_fallback":
            # The party's own money on the party's own clock: a cap
            # here could strand the fallback in congestion, which
            # is the one spend that must always be possible.
            self._amounts(body, "fee_sats")
            if body["fee_sats"] < 1:
                _err("a fallback claim pays a fee of at least one "
                     "satoshi")
        elif kind == "settle_vault":
            self._fee(body, coin["sats"], gp.PRESIGNED_FEE_CAP_BPS)
        else:
            self._fee(body, coin["sats"])
        created, exited = [], 0
        if kind == "roll_vault":
            if not coin["maturity"] <= at < (
                    coin["maturity"] + _REFUND_ERA_AFTER_MATURITY):
                _err("a migration roll stands at maturity and "
                     "before the refund era; early re-lock is not "
                     "a mechanism here (it would spend the outpoint "
                     "603 pre-signed CETs stand on) and a roll in "
                     "the refund era races a live refund")
            self._amounts(body, "topup_sats", "change_sats")
            spec = self._output(body["successor"],
                                ("vault_id", "txid", "vout", "sats"),
                                "successor vault")
            if not gp._is_hex64(spec["vault_id"]) \
                    or spec["vault_id"] == coin["vault_id"]:
                _err("the successor is a new vault, not the old one "
                     "renamed")
            created.append(self._created(
                coin, "vault", self.current_epoch, spec,
                vault_id=spec["vault_id"],
                maturity=at + gp.MATURITY_SECONDS))
            if body["hp_leg_escrow"] is not None:
                escrow = self._output(body["hp_leg_escrow"],
                                      ("txid", "vout", "sats"),
                                      "HP-leg escrow")
                # A live transaction chooses its destinations: the
                # old HP leg is born under the current set, on the
                # old vault's fallback clock.
                created.append(self._created(
                    coin, "hp_leg_escrow", self.current_epoch, escrow))
            if body["change_sats"] and \
                    body["change_sats"] <= gp.P2TR_DUST_SATS:
                _err("dust change; adjust the fee, do not fold "
                     "collateral anywhere silently")
            exited = body["change_sats"]
            total_in = coin["sats"] + body["topup_sats"]
        elif kind == "settle_vault":
            if at < coin["maturity"]:
                _err("settlement before maturity; the pre-signed "
                     "transactions are not live yet")
            self._amounts(body, "exit_sats")
            holder = self._output(body["holder_escrow"],
                                  ("txid", "vout", "sats"),
                                  "holder escrow")
            # Pre-signed bytes: the escrows are the old set's,
            # honestly, and the overlap grows here and only here.
            created.append(self._created(
                coin, "holder_escrow", coin["epoch"], holder))
            if body["hp_leg_escrow"] is not None:
                escrow = self._output(body["hp_leg_escrow"],
                                      ("txid", "vout", "sats"),
                                      "HP-leg escrow")
                created.append(self._created(
                    coin, "hp_leg_escrow", coin["epoch"], escrow))
            exited, total_in = body["exit_sats"], coin["sats"]
        elif kind == "migrate_escrow":
            self._before_margin(coin, at, "migration")
            self._amounts(body, "topup_sats")
            if body["topup_sats"] != body["fee_sats"]:
                _err("an escrow migration's fee is its top-up, "
                     "exactly; holders' satoshis are preserved to "
                     "the satoshi, never shaved for the miner")
            spec = self._output(body["successor"], ("txid", "vout"),
                                "successor escrow")
            created.append(self._created(
                coin, coin["kind"], self.current_epoch, spec,
                sats=coin["sats"]))
            total_in = coin["sats"] + body["topup_sats"]
        elif kind == "distribute_escrow":
            self._before_margin(coin, at, "distribution")
            self._amounts(body, "paid_sats", "topup_sats")
            exited = body["paid_sats"]
            total_in = coin["sats"] + body["topup_sats"]
        else:                                   # claim_fallback
            if at < coin["fallback_locktime"]:
                _err("the CLTV fallback is not live yet; before it, "
                     "the guard leaf is the only spend")
            self._amounts(body, "paid_sats")
            if body["paid_sats"] <= gp.P2TR_DUST_SATS:
                _err("a fallback claim at or below dust relays "
                     "nowhere")
            exited, total_in = body["paid_sats"], coin["sats"]
        if total_in != (sum(c["sats"] for c in created) + exited
                        + body["fee_sats"]):
            _err(f"satoshis do not conserve: {total_in} in, "
                 f"{sum(c['sats'] for c in created)} created + "
                 f"{exited} exited + {body['fee_sats']} fee; a "
                 "migration that mints or burns a satoshi is "
                 "refused whole")
        txids = {c["txid"] for c in created}
        if len(txids) > 1 or coin["txid"] in txids:
            _err("created coins are outputs of one new transaction, "
                 "never of the transaction being spent or of two")
        batch = {}
        # The spent coin frees its (vault, kind) name only for a
        # successor escrow of the same vault; admit against the
        # state with the input removed, without mutating it.
        live = self.coins.pop(_outpoint(coin))
        try:
            names = self._names()
            for made in created:
                self._admit(made, batch, names)
        finally:
            self.coins[_outpoint(coin)] = live
        return coin, created, exited

    def _before_margin(self, coin, at, what):
        if at >= (coin["fallback_locktime"]
                  - gp.DISTRIBUTION_MARGIN_SECONDS):
            _err(f"escrow {what} inside the CLTV fallback margin; "
                 "a guard spend and the fallback spend never race, "
                 "and inside the margin the coin waits for the "
                 "party")

    def apply(self, body, signatures):
        """Verify the signers the script demands, then move the coin.

        Vault roll: five old guards and both parties, the leaf
        itself.  Escrow migration and distribution: five old
        guards.  Fallback: the original party alone.  Settlement:
        the pinned observer, the bytes having been pre-signed.
        Retirement: five current guards.
        """
        if not isinstance(body, dict) \
                or body.get("kind") not in _EVENT_FIELDS \
                or not isinstance(signatures, dict):
            _err("malformed migration act; refusing it whole")
        coin, created, exited = self._validate(body)
        digest = event_digest(body)
        kind = body["kind"]
        expected = {"roll_vault": {"guards", "user", "hp"},
                    "settle_vault": {"observer"},
                    "claim_fallback": {"party"}}.get(kind, {"guards"})
        if set(signatures) != expected:
            _err(f"{kind} is signed by exactly {sorted(expected)}; "
                 "extra or missing signers are another act")
        if kind == "retire_epoch":
            self._guard_quorum(signatures["guards"],
                               self.current_epoch, digest,
                               "epoch retirement")
        elif kind == "settle_vault":
            self._one_signature(signatures["observer"], self.observer,
                                digest, "the pinned chain observer")
        elif kind == "claim_fallback":
            party = (coin["user_pubkey"]
                     if coin["kind"] == "holder_escrow"
                     else coin["hp_pubkey"])
            self._one_signature(signatures["party"], party[2:], digest,
                                "the escrow's original party")
        else:
            self._guard_quorum(signatures["guards"], coin["epoch"],
                               digest, kind)
            if kind == "roll_vault":
                self._one_signature(signatures["user"],
                                    coin["user_pubkey"][2:], digest,
                                    "the user")
                self._one_signature(signatures["hp"],
                                    coin["hp_pubkey"][2:], digest,
                                    "the hedge provider")
        return self._apply_verified(body, coin, created, exited,
                                    signatures)

    def _apply_verified(self, body, coin, created, exited, signatures):
        if body["kind"] == "retire_epoch":
            receipt = self._receipt(body, signatures)
            self.retired[body["epoch"]] = receipt["digest"]
            return receipt
        del self.coins[_outpoint(coin)]
        self.spent[_outpoint(coin)] = coin
        for made in created:
            self.coins[_outpoint(made)] = made
        self.totals["topup_sats"] += body.get("topup_sats", 0)
        self.totals["exited_sats"] += exited
        self.totals["fee_sats"] += body["fee_sats"]
        return self._receipt(
            {**body, "created": [_outpoint(c) for c in created],
             "exited_sats": exited}, signatures)

    def _receipt(self, body, signatures):
        receipt = {"sequence": len(self.receipts),
                   "prev": (self.receipts[-1]["digest"]
                            if self.receipts else self.chain_head),
                   "body": copy.deepcopy(body),
                   "signatures": copy.deepcopy(signatures)}
        receipt["digest"] = hashlib.sha256(
            gp._canonical(receipt)).hexdigest()
        self.receipts.append(receipt)
        return copy.deepcopy(receipt)

    # -- the account ---------------------------------------------------

    def account(self):
        """Live coins by epoch and the conservation identity, whole.

        Partial migration is this dict, not a percentage somebody
        chose: which epochs still hold which coins and satoshis,
        what exited, what fees and top-ups moved, and whether the
        identity initial + born + top-up == live + exited + fees
        stands to the satoshi.
        """
        epochs = {}
        for coin in self.coins.values():
            row = epochs.setdefault(
                coin["epoch"], {"coins": 0, "sats": 0, "vaults": 0,
                                "escrows": 0})
            row["coins"] += 1
            row["sats"] += coin["sats"]
            row["vaults" if coin["kind"] == "vault"
                else "escrows"] += 1
        live = sum(c["sats"] for c in self.coins.values())
        return {"current_epoch": self.current_epoch,
                "epochs": epochs, "live_sats": live,
                "spent_coins": len(self.spent),
                "retired_epochs": sorted(self.retired),
                "receipts": len(self.receipts), **self.totals,
                "conserved": (self.totals["initial_sats"]
                              + self.totals["born_sats"]
                              + self.totals["topup_sats"]
                              == live + self.totals["exited_sats"]
                              + self.totals["fee_sats"])}

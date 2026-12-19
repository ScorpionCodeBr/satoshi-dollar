"""A guard act that signs a migration sighash, under decision memory.

``migration_sighash.py`` closed the sighashes and the witnesses and
named this round: "an old guard producing a sighash signature
through its own node -- with the decision memory that must make
signing two migrations of one coin impossible, not merely refused
after the fact".  This module is that act, in labelled emulation,
and only that act: one guard, the coin input, one BIP-342 signature.
The parties and the top-up owners still sign elsewhere; a quorum is
five of these acts on five stores plus theirs, judged whole by
``assemble_migration_witness``.

Memory is the guard's own, reused, never a second store.  The act
runs through ``GuardNode._witnessed_transact`` -- the same flock,
pins, bounded reads, refusal ledger and burn-before-release
chokepoint as every signing act, witnessed off-store before release
when a custodian stands at this key.  What is new is the key the
decision burns under.  ``_run`` keys a decision by the statement
digest, which is exactly wrong here: two conflicting migrations of
one coin are two digests, so digest-keyed memory would sign both
and remember both.  This act keys memory by *input outpoint*, the
thing a chain can spend once: one immutable decision per input of
the transaction, the coin and every top-up, all burned in the one
commit that releases the signature.  A second migration of the
coin, the coin riding another migration as its top-up, one top-up
funding two migrations -- each meets an outpoint already burned
under another transaction and refuses before any signature is
made, under the store lock, so a stale second process meets the
same wall.  Chain head and clock are recorded but are not the
identity: a forked ledger or a restated ``at`` cannot mint a second
slot for one outpoint, and the identical transaction is the
identical sighash whoever presents it.

The sighash is never the caller's.  There is no sighash parameter,
and a body carrying one dies on the ledger's exact keys.  The act
re-derives the judged body through ``ledger.prepare`` and the
sighash, leaf, control block and prevouts through
``migration_signing_plan`` -- the BIP-341-vector-pinned code -- and
signs that, or nothing.  The seat is judged too: this node's key
must be the coin's own epoch set at this guard's seat, so a
successor key signs no old leaf and an old key no current one.

Idempotent re-release, deliberately unlike ``_run``.  The burned
decision carries the signature itself, and the identical
transaction presented again -- after a crash between burn and
delivery, after restart -- returns that same signature, re-verified
under this key over the re-derived sighash before it leaves.  A
sighash signature is public the moment it is used; withholding the
one already burned would buy no safety and would lock the coin
behind a lost message.  Anything that differs -- one satoshi, one
prevout, one output, another leaf -- is a conflict, refused by
name, the refusal burned.

What this exposes, stated plainly.  (1) The replaced guard has no
witnessed signing path.  Custody stands at the successor key, the
old node refuses at construction against the witnessed chain, and
``_witnessed_transact`` refuses a retired key -- so a retained old
key can run this act only on an uncustodied store, where a whole
disk rolled back whole forgets the burn, exactly the window head
custody was built to close.  In the fixture rotation one seat is
replaced and six keys carry over; a rotation that replaced five or
more would leave no custodied quorum able to sign the old coins at
all.  A migration-signing witness for retained keys is the named
next round, not claimed here.  (2) Burn-first is a lock-in.  The
first ledger-valid migration of a coin is the only one this guard
will ever sign, even if its top-up owner never signs or its fee
never relays; equivocation safety is bought with that liveness,
and the fee-rate and top-up-owner judgments belong *before* this
act is called.  What the act itself refuses is the provably
unspendable shape the ledger allows: another inventoried guarded
coin declared as a key-path top-up, whose NUMS script nobody can
key-path sign -- burning a coin behind that would be a free
denial.  (3) The ledger is the caller's object.  A guard whose
process is handed a ledger nobody custodied signs against that
ledger's inventory; wiring this act to ``CustodiedMigration``'s
re-proved ledger for carry-over seats, and to whatever retained-key
memory answers (1), is coordination this round prepares.

Residues, never faked: real key custody and hardware, transport
and coordination between the seven stores, chain-verified prevouts,
script execution and relay, recovery below quorum (the author's
open decision; no flag here), a second rotation mid-drain.
Labelled test keys, one process, no mainnet, no real funds.
"""

from __future__ import annotations

import guard_policy as gp   # puts satd-oracle on the path
import bip340
import migration_sighash as ms

__all__ = ["sign_migration_coin"]

#: One decision per input outpoint, never per digest or chain head.
_INPUT = "satd-migration-input:v1:"
#: The fields that are the decision.  Clock, chain head and the
#: signature are recorded beside them, never part of the identity.
_IDENTITY = ("kind", "coin", "epoch", "tx_hex", "coin_sighash",
             "leaf", "control_block", "prevouts")


def _err(message):
    raise gp.GuardError(message)


def sign_migration_coin(node, ledger, body, *, now):
    """This guard's coin signature, burned before it is released.

    Returns ``{"guard_id", "signature", "coin", "epoch",
    "coin_sighash", "reissued"}`` -- the first two are exactly the
    seat entry ``assemble_migration_witness`` judges.  Refusals
    raise ``GuardError``; a conflict's refusal is burned into the
    refusal ledger first, and no signature for the conflicting
    transaction is ever made.
    """
    if not gp._is_int(now) or now < 0:
        _err("the guard's clock must be a whole number of seconds")
    # Off the store lock: the ledger judges the act whole (exact
    # keys, clocks, conservation, re-derived bytes, a coin already
    # spent refused by name) and the plan re-derives the sighash.
    # No sighash, leaf or prevout is ever taken from the caller.
    if not isinstance(body, dict) \
            or body.get("kind") not in ms._KINDS:
        _err("only the exact-bytes acts carry sighashes here "
             f"({', '.join(ms._KINDS)}); a policy-only event has no "
             "transaction to sign")
    body = ledger.prepare(body)
    if body["at"] > now:
        _err("the act claims a clock past this guard's own; memory "
             "does not burn a migration before its time")
    plan = ms.migration_signing_plan(ledger, body)
    coin = ledger.coins[plan["coin"]]
    epoch = plan["epoch"]
    if ledger.sets[epoch][node.guard_id - 1] != node.pubkey.hex():
        _err(f"this guard's key is not seat {node.guard_id} of the "
             f"epoch {epoch} set that guards this coin; a successor "
             "key signs no old leaf, and an old key no current one")
    prevouts = [{"outpoint": plan["coin"], "sats": coin["sats"],
                 "script": coin["script"]}] + [
        {"outpoint": t["outpoint"], "sats": t["sats"],
         "script": t["script"]} for t in plan["topups"]]
    for topup in prevouts[1:]:
        if topup["outpoint"] in ledger.coins \
                or topup["outpoint"] in ledger.spent:
            _err(f"top-up {topup['outpoint']} is an inventoried "
                 "guarded coin, live or spent; its NUMS script has "
                 "no key path, so this transaction can never be "
                 "witnessed -- refusing to burn this coin behind it")
    decision = {"act": "migration_sighash_signing",
                "kind": plan["kind"], "coin": plan["coin"],
                "epoch": epoch, "tx_hex": body["tx_hex"],
                "coin_sighash": plan["coin_sighash"],
                "leaf": plan["leaf"],
                "control_block": plan["control_block"],
                "prevouts": prevouts,
                "chain_head": ledger.chain_head,
                "guard_id": node.guard_id, "at": now}
    sighash = bytes.fromhex(plan["coin_sighash"])

    def transact(store):
        # Under the store lock, and only here: every input outpoint
        # is read from the pinned store (bounded, pin-judged; a
        # corrupt or oversized decision refuses, never signs), and
        # the signature is made only once every slot stands free or
        # already holds this exact decision.
        burned = []
        for prevout in prevouts:
            entry = node._state._read_decision(
                _INPUT + prevout["outpoint"])
            if entry is None:
                continue
            if not isinstance(entry, dict) \
                    or entry.get("act") != decision["act"] \
                    or any(entry.get(field) != decision[field]
                           for field in _IDENTITY):
                detail = (
                    f"input {prevout['outpoint']} already stands "
                    "burned under another migration in this guard's "
                    "decision memory; one outpoint, one transaction "
                    "-- a second, conflicting spend is refused "
                    "before any signature is made")
                store["refusals"].append(
                    {"act": "migration_sighash_signing", "at": now,
                     "reason": "equivocation_refused",
                     "detail": detail})
                return {"refused": detail}, True
            burned.append(entry)
        if burned:
            if len(burned) != len(prevouts):
                _err("this migration stands burned under some of "
                     "its inputs and not others; memory no commit "
                     "here wrote -- refusing it whole, signing "
                     "nothing")
            signature = burned[0].get("signature")
            if not isinstance(signature, str) \
                    or len(signature) != 128 \
                    or any(c not in "0123456789abcdef"
                           for c in signature) \
                    or any(e.get("signature") != signature
                           for e in burned) \
                    or not bip340.schnorr_verify(
                        node.pubkey, sighash,
                        bytes.fromhex(signature)):
                _err("the burned migration decision carries no "
                     "signature verifying under this key over the "
                     "re-derived sighash; refusing the memory "
                     "whole, signing nothing")
            return {"signature": signature, "reissued": True}, False
        decision["signature"] = bip340.schnorr_sign(
            node._secret, sighash).hex()
        for prevout in prevouts:
            store["decisions"][_INPUT + prevout["outpoint"]] = decision
        return {"signature": decision["signature"],
                "reissued": False}, True

    # Released only once the burn commits -- and, where a custodian
    # stands at this key, only once the witness accepts its head.
    result = node._witnessed_transact(transact, now)
    if "refused" in result:
        _err(result["refused"])
    return {"guard_id": node.guard_id,
            "signature": result["signature"],
            "coin": plan["coin"], "epoch": epoch,
            "coin_sighash": plan["coin_sighash"],
            "reissued": result["reissued"]}

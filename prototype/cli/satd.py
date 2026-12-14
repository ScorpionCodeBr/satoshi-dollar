#!/usr/bin/env python3
"""SATD Phase 1 CLI lifecycle driver (PHASE1_PLAN.md WP4).

Commands: propose, fund, activate, accrue-stability-fee, settle,
roll, redeem, seed-fund, gap-default, cancel, status.
gap-default is the WP6 failure
path: a `default` attestation below the DLC floor defaults the
vault, the BTC insurance fund pays the shortfall first, and the
remainder is a recorded haircut.
Each moves a vault through exactly the spec section 2 states; the
local ledger (ledger.py) is the rollup stub of spec section 9 and
never holds BTC.

Settlement verification follows the vault's recorded funding mode:
a Signet-funded vault settles/redeems/rolls/defaults only against a
broadcast CET read back from the node (`--cet-txid` required; the CET
must spend exactly the two funding outpoints and pay the user exactly
the CET payout at the user payout address, the HP at most its share
at the HP payout address, fee from the HP share). A fixture vault
records at most a `fixture-` CET id and never touches the node.

Funding verification has two modes, and they are never confused:
  --mode signet           confirmations AND the funding output
                          (address + amount + vout) are read from
                          the local Signet node (bitcoin-cli
                          getrawtransaction; needs the tx in a
                          wallet or txindex). The output must pay
                          exactly the collateral to the vault's bound
                          funding address, derived at propose time
                          from the two party keys; a confirmed tx
                          paying anywhere else is refused.
  --mode offline-fixture  no chain is involved; txids must start with
                          "fixture-". This exists so the lifecycle can
                          be exercised before faucet coins arrive. A
                          fixture run is NOT a Signet run and proves
                          nothing on-chain (that is WP5).

Signet only. No mainnet, no token, no real funds.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from decimal import Decimal  # noqa: E402

from ledger import Ledger, LedgerError, collateral_sats  # noqa: E402
import vault_address  # noqa: E402


def _print(obj):
    print(json.dumps(obj, indent=2, sort_keys=True))


def _strict_json_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise LedgerError(
                f"duplicate JSON key in attestation file: {key}")
        obj[key] = value
    return obj


def _reject_json_constant(name):
    raise LedgerError(
        f"non-JSON constant in attestation file: {name}")


def _load_attestation(path):
    """Read an attestation (or oracle evidence wrapper) strictly.

    Premise check 2026-12-13: plain json.load accepted duplicate
    keys last-wins, so a file showing one price to a reader and
    settling at another loaded silently; a non-object file
    crashed with AttributeError instead of a refusal. The oracle
    writer never emits duplicates or non-JSON constants."""
    try:
        with open(path) as f:
            data = json.load(
                f, object_pairs_hook=_strict_json_object,
                parse_constant=_reject_json_constant)
    except LedgerError:
        raise
    except (OSError, ValueError) as exc:
        raise LedgerError(
            f"cannot read attestation file {path}: {exc}") from None
    if not isinstance(data, dict):
        raise LedgerError("attestation file is not a JSON object")
    # Accept a raw attestation or the oracle service evidence wrapper.
    attestation = data.get("attestation", data)
    if not isinstance(attestation, dict):
        raise LedgerError("attestation is not a JSON object")
    return attestation


def _load_refund_evidence(path):
    """Refund evidence {confirmations, inputs, outputs} from a
    file, read strictly (duplicate keys / non-JSON constants
    refuse, never last-wins). Fixture vaults only: a Signet
    refund's evidence is read back from the node, so a file can
    never substitute for the broadcast transaction. The ledger
    checks the exact shape and split."""
    try:
        with open(path) as f:
            data = json.load(
                f, object_pairs_hook=_strict_json_object,
                parse_constant=_reject_json_constant)
    except LedgerError:
        raise
    except (OSError, ValueError) as exc:
        raise LedgerError(
            f"cannot read refund evidence file {path}: {exc}"
        ) from None
    if not isinstance(data, dict):
        raise LedgerError("refund evidence file is not a JSON object")
    return data


def _bitcoin_cli(*args):
    cli = shutil.which("bitcoin-cli") or os.path.expanduser(
        "~/.local/bin/bitcoin-cli")
    return subprocess.run(
        [cli, "-signet", *args],
        capture_output=True, text=True, timeout=30)


def _signet_tx(txid):
    proc = _bitcoin_cli("getrawtransaction", txid, "true")
    if proc.returncode != 0:
        raise LedgerError(
            f"Signet node cannot report tx {txid}: "
            f"{proc.stderr.strip() or proc.stdout.strip()}")
    return json.loads(proc.stdout)


def _signet_tx_out(txid, vout):
    """The unspent output {value, scriptPubKey, confirmations} at
    txid:vout, or None when it is spent (or never existed).

    `gettxout` with mempool inclusion: an output a mempool CET or
    refund already spends reads as spent here, before it confirms.
    `getrawtransaction` alone cannot tell a live lock from a spent
    one -- it reports the funding transaction identically either
    way (premise check 2026-12-13)."""
    proc = _bitcoin_cli("gettxout", txid, str(vout), "true")
    if proc.returncode != 0:
        raise LedgerError(
            f"Signet node cannot report output {txid}:{vout}: "
            f"{proc.stderr.strip() or proc.stdout.strip()}")
    if not proc.stdout.strip():
        return None
    return json.loads(proc.stdout)


def _require_unspent(txid, vout, address, sats):
    """Refuse unless txid:vout is still unspent, paying exactly
    `sats` to `address` -- the live lock, not its history."""
    out = _signet_tx_out(txid, vout)
    if out is None:
        raise LedgerError(
            f"funding output {txid}:{vout} is already spent; "
            "the lock it paid has left the vault, so it backs "
            "no funding or mint")
    value_sats = Decimal(str(out.get("value", 0))) * 100_000_000
    out_address = out.get("scriptPubKey", {}).get("address")
    if value_sats != sats or out_address != address:
        raise LedgerError(
            f"unspent output {txid}:{vout} pays {value_sats} sats "
            f"to {out_address}, not {sats} sats to the vault "
            f"funding address {address}")


def _signet_funding_evidence(txid, address, sats):
    """(confirmations, output evidence) for one funding tx.

    The tx must contain exactly one output paying `sats` to the
    vault's bound funding `address`, and that output must still be
    unspent (`gettxout`, mempool included). Zero matches means the
    lock went somewhere else (or for the wrong amount); more than
    one means the evidence is ambiguous; a spent match means the
    collateral already left through a CET, a refund, or a
    conflicting spend. All are refused here, before the ledger is
    touched."""
    tx = _signet_tx(txid)
    matches = []
    for vout in tx.get("vout", []):
        script = vout.get("scriptPubKey", {})
        value_sats = Decimal(str(vout.get("value", 0))) * 100_000_000
        if script.get("address") == address and value_sats == sats:
            matches.append(vout["n"])
    if len(matches) != 1:
        raise LedgerError(
            f"funding tx {txid} has {len(matches)} outputs paying "
            f"{sats} sats to the vault funding address {address}; "
            "exactly one is required")
    _require_unspent(txid, matches[0], address, sats)
    return int(tx.get("confirmations", 0)), {
        "address": address, "sats": sats, "vout": matches[0],
        "unspent": True}


def _cet_evidence_from_tx(tx):
    """CET evidence {confirmations, inputs, outputs} from a node tx.

    Pure extraction; the ledger checks it against the vault's
    funding outpoints, payout addresses, and CET split."""
    return {
        "confirmations": int(tx.get("confirmations", 0)),
        "inputs": [{"txid": vin.get("txid"), "vout": vin.get("vout")}
                   for vin in tx.get("vin", [])],
        "outputs": [
            {"address": vout.get("scriptPubKey", {}).get("address"),
             "sats": int(Decimal(str(vout.get("value", 0)))
                         * 100_000_000)}
            for vout in tx.get("vout", [])],
    }


def _cet_args(args, ledger, vault_id):
    """(cet_txid, cet_evidence) for settle/redeem/roll/gap-default.

    The mode comes from the vault's recorded funding, never from a
    caller flag: a Signet-funded vault settles only against a CET
    read back from the node, and a fixture vault never touches the
    node. The ledger re-checks all of it."""
    vault = ledger.status(vault_id)
    mode = (vault.get("funding") or {}).get("mode")
    if mode == "signet":
        if not args.cet_txid:
            raise LedgerError(
                "signet-funded vault settles only against a "
                "broadcast CET: --cet-txid is required")
        return args.cet_txid, _cet_evidence_from_tx(
            _signet_tx(args.cet_txid))
    return args.cet_txid, None


def _refund_args(args, ledger, vault_id):
    """(refund_txid, refund_evidence) for cancel.

    Premise check 2026-12-13: Ledger.cancel existed with its
    joint-refund gate, but the CLI had no cancel command at all,
    so an expired proposal could not be cancelled and a FUNDED
    vault's broadcast joint refund could not be booked by the
    operator -- the exit existed only as a library call. The
    evidence source follows the vault's recorded state/mode,
    never a caller flag, exactly like _cet_args: a Signet FUNDED
    vault's refund evidence is read back from the node (a
    --refund-evidence file is refused, never substituted); a
    fixture FUNDED vault takes the evidence file (its refund
    claim needs the same proof, labelled fixture); a PROPOSED
    or bad-record vault cancels plainly and the ledger refuses
    any refund claim attached to it."""
    vault = ledger.status(vault_id)
    mode = (vault.get("funding") or {}).get("mode")
    if vault.get("state") == "FUNDED" and mode == "signet":
        if args.refund_evidence:
            raise LedgerError(
                "signet-funded vault cancels only against the "
                "joint refund read back from the node; "
                "--refund-evidence is fixture-only and cannot "
                "substitute for the broadcast transaction")
        if not args.refund_txid:
            return None, None  # ledger: plain safe exit or refusal
        return args.refund_txid, _cet_evidence_from_tx(
            _signet_tx(args.refund_txid))
    evidence = (_load_refund_evidence(args.refund_evidence)
                if args.refund_evidence else None)
    return args.refund_txid, evidence


def _funding_unspent(ledger, vault_id):
    """{"user": True, "hp": True} re-read from the node for a
    Signet-funded vault, else None (fixture: no chain to read).

    Activation mints, so both funding outputs are re-proved
    unspent at that moment; a spend between fund and activate
    refuses here and in the ledger."""
    vault = ledger.status(vault_id)
    funding = vault.get("funding") or {}
    if funding.get("mode") != "signet":
        return None
    for role in ("user", "hp"):
        output = funding.get(f"{role}_output") or {}
        _require_unspent(funding[f"{role}_txid"], output["vout"],
                         output["address"], output["sats"])
    return {"user": True, "hp": True}


def _expected_funding(ledger, vault_id, attestation=None):
    """(funding address, per-side sats) a funding tx must pay.

    For a roll the successor vault has the same party keys (hence
    the same funding address) and locks M / P1 per side."""
    vault = ledger.status(vault_id)
    address = vault.get("funding_address")
    if not address:  # pre-binding record: derive from the keys
        address = vault_address.funding_address(
            bytes.fromhex(vault["user_pubkey"]),
            bytes.fromhex(vault["hp_pubkey"]))["address"]
    if attestation is not None:
        sats = collateral_sats(vault["mint_cents"],
                               attestation["price_usd_cents"])
    else:
        sats = vault["collateral_sats_per_side"]
    return address, sats


def _funding_args(args, ledger, vault_id, prefix="", attestation=None):
    user_txid = getattr(args, prefix + "user_txid")
    hp_txid = getattr(args, prefix + "hp_txid")
    if args.mode == "signet":
        address, sats = _expected_funding(ledger, vault_id, attestation)
        user_conf, user_out = _signet_funding_evidence(
            user_txid, address, sats)
        hp_conf, hp_out = _signet_funding_evidence(hp_txid, address, sats)
        return {
            "user_txid": user_txid, "hp_txid": hp_txid,
            "user_confirmations": user_conf,
            "hp_confirmations": hp_conf,
            "user_funding_output": user_out,
            "hp_funding_output": hp_out,
            "mode": "signet",
        }
    return {
        "user_txid": user_txid, "hp_txid": hp_txid,
        "user_confirmations": 1, "hp_confirmations": 1,
        "mode": "offline-fixture",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="SATD Phase 1 CLI (WP4)")
    parser.add_argument("--ledger", default="satd-ledger.json",
                        help="ledger JSON file (default: %(default)s)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("propose")
    p.add_argument("--user-pubkey", required=True, help="33-byte compressed hex")
    p.add_argument("--hp-pubkey", required=True, help="33-byte compressed hex")
    p.add_argument("--oracle-pubkey", required=True, help="32-byte x-only hex")
    p.add_argument("--mint-cents", type=int, default=1_000_000)
    p.add_argument("--p0-cents", type=int, default=9_000_000)
    p.add_argument("--created-at", type=int)
    p.add_argument("--cet-fee-sats", type=int, default=212,
                   help="agreed CET miner fee recorded in the vault "
                        "terms (default: %(default)s, the signed "
                        "212 vB CET at 1 sat/vB); settlement "
                        "evidence must carry exactly this fee")
    p.add_argument("--refund-fee-per-side-sats", type=int, default=106,
                   help="agreed joint-refund fee share per side "
                        "(default: %(default)s)")

    p = sub.add_parser("fund")
    p.add_argument("vault_id")
    p.add_argument("--user-txid", required=True)
    p.add_argument("--hp-txid", required=True)
    p.add_argument("--mode", choices=("signet", "offline-fixture"),
                   default="signet")
    p.add_argument("--now", type=int,
                   help="rehearsal funding time within the 24 h "
                        "proposal window, offline-fixture only "
                        "(default: wall clock)")

    p = sub.add_parser("activate")
    p.add_argument("vault_id")
    p.add_argument("--now", type=int,
                   help="rehearsal activation time before maturity, "
                        "offline-fixture only (default: wall clock)")

    for name in ("settle", "redeem"):
        p = sub.add_parser(name)
        p.add_argument("vault_id")
        p.add_argument("--attestation", required=True,
                       help="attestation JSON (or oracle evidence file)")
        p.add_argument("--oracle-pubkey", required=True)
        p.add_argument("--cet-txid")
        p.add_argument("--now", type=int,
                       help="rehearsal verification time, "
                            "offline-fixture vaults only "
                            "(default: wall clock)")
        if name == "settle":
            p.add_argument(
                "--manual", action="store_true",
                help="label a pre-maturity settle as manual "
                     "(Phase 1 WP5 acceptance only; recorded)")

    p = sub.add_parser("roll")
    p.add_argument("vault_id")
    p.add_argument("--attestation", required=True)
    p.add_argument("--oracle-pubkey", required=True)
    p.add_argument("--cet-txid")
    p.add_argument("--now", type=int,
                   help="rehearsal verification time, "
                        "offline-fixture vaults only")
    p.add_argument("--manual", action="store_true",
                   help="label a below-trigger roll as manual "
                        "(Phase 1 WP5 acceptance only; recorded)")
    p.add_argument("--hp-available-topup-sats", type=int,
                   help="fail closed if the top-up exceeds this")
    p.add_argument("--new-user-txid")
    p.add_argument("--new-hp-txid")
    p.add_argument("--mode", choices=("signet", "offline-fixture"),
                   default="signet")

    p = sub.add_parser("seed-fund")
    p.add_argument("--sats", type=int, required=True)
    p.add_argument("--note", default="")

    p = sub.add_parser("gap-default")
    p.add_argument("vault_id")
    p.add_argument("--attestation", required=True,
                   help="default attestation JSON (below the DLC floor)")
    p.add_argument("--oracle-pubkey", required=True)
    p.add_argument("--cet-txid")
    p.add_argument("--now", type=int,
                   help="rehearsal verification time, "
                        "offline-fixture vaults only")

    p = sub.add_parser("cancel")
    p.add_argument("vault_id")
    p.add_argument("--refund-txid",
                   help="joint refund transaction id (FUNDED vaults "
                        "only, at/after maturity + 7 days; Signet "
                        "evidence is read back from the node)")
    p.add_argument("--refund-evidence",
                   help="refund evidence JSON file "
                        "{confirmations, inputs, outputs} "
                        "(offline-fixture vaults only)")
    p.add_argument("--reason", default="funding timeout")
    p.add_argument("--now", type=int,
                   help="rehearsal cancellation time, "
                        "offline-fixture vaults only "
                        "(default: wall clock)")

    p = sub.add_parser("accrue-stability-fee")
    p.add_argument("vault_id")
    p.add_argument("--days", type=int, required=True,
                   help="whole days already elapsed since activation "
                        "(or since the last accrual); the ledger "
                        "refuses a period ending after now")
    p.add_argument("--now", type=int,
                   help="rehearsal accrual time, "
                        "offline-fixture vaults only "
                        "(default: wall clock)")

    p = sub.add_parser("status")
    p.add_argument("vault_id", nargs="?")

    args = parser.parse_args(argv)
    try:
        # Inside the try: a refused ledger file is a clean
        # "rejected:" exit, not a traceback.
        ledger = Ledger(args.ledger)
        if args.cmd == "propose":
            vault = ledger.propose(
                user_pubkey33=bytes.fromhex(args.user_pubkey),
                hp_pubkey33=bytes.fromhex(args.hp_pubkey),
                oracle_pubkey32=bytes.fromhex(args.oracle_pubkey),
                mint_cents=args.mint_cents, p0_cents=args.p0_cents,
                created_at=args.created_at,
                cet_fee_sats=args.cet_fee_sats,
                refund_fee_per_side_sats=(
                    args.refund_fee_per_side_sats))
            _print(vault)
        elif args.cmd == "fund":
            _print(ledger.fund(
                args.vault_id, now=args.now,
                **_funding_args(args, ledger, args.vault_id)))
        elif args.cmd == "activate":
            _print(ledger.activate(
                args.vault_id, now=args.now,
                funding_unspent=_funding_unspent(
                    ledger, args.vault_id)))
        elif args.cmd in ("settle", "redeem"):
            fn = ledger.settle if args.cmd == "settle" else ledger.redeem
            cet_txid, cet_evidence = _cet_args(
                args, ledger, args.vault_id)
            kwargs = {"manual": True} if getattr(args, "manual", False) \
                else {}
            vault, cet = fn(
                args.vault_id, _load_attestation(args.attestation),
                bytes.fromhex(args.oracle_pubkey), now=args.now,
                cet_txid=cet_txid, cet_evidence=cet_evidence, **kwargs)
            _print({"vault": vault, "cet": cet})
        elif args.cmd == "roll":
            attestation = _load_attestation(args.attestation)
            new_funding = None
            if args.new_user_txid or args.new_hp_txid:
                if not (args.new_user_txid and args.new_hp_txid):
                    raise LedgerError(
                        "roll funding needs both --new-user-txid and "
                        "--new-hp-txid")
                new_funding = _funding_args(
                    args, ledger, args.vault_id, prefix="new_",
                    attestation=attestation)
            cet_txid, cet_evidence = _cet_args(
                args, ledger, args.vault_id)
            old, new, detail = ledger.roll(
                args.vault_id, attestation,
                bytes.fromhex(args.oracle_pubkey), now=args.now,
                cet_txid=cet_txid, cet_evidence=cet_evidence,
                hp_available_topup_sats=args.hp_available_topup_sats,
                new_funding=new_funding, manual=args.manual)
            _print({"old_vault": old, "new_vault": new, "detail": detail})
        elif args.cmd == "seed-fund":
            _print({"insurance_fund_sats": ledger.seed_insurance_fund_sats(
                args.sats, note=args.note)})
        elif args.cmd == "gap-default":
            cet_txid, cet_evidence = _cet_args(
                args, ledger, args.vault_id)
            vault, detail = ledger.gap_default(
                args.vault_id, _load_attestation(args.attestation),
                bytes.fromhex(args.oracle_pubkey), now=args.now,
                cet_txid=cet_txid, cet_evidence=cet_evidence)
            _print({"vault": vault, "detail": detail})
        elif args.cmd == "cancel":
            refund_txid, refund_evidence = _refund_args(
                args, ledger, args.vault_id)
            _print(ledger.cancel(
                args.vault_id, now=args.now, reason=args.reason,
                refund_txid=refund_txid,
                refund_evidence=refund_evidence))
        elif args.cmd == "accrue-stability-fee":
            # Premise check 2026-12-14: Ledger.accrue_stability_fee
            # existed (with its elapsed-time period gate) but the
            # CLI had no command for it, so the operator could not
            # book the stability fee -- or its 20% insurance-fund
            # share -- through the lifecycle driver at all; the
            # fee existed only as a library call. The clock rule
            # is the ledger's: --now is a rehearsal clock for
            # offline-fixture vaults only, wall time for Signet.
            fee_cents = ledger.accrue_stability_fee(
                args.vault_id, days=args.days, now=args.now)
            _print({"vault_id": args.vault_id, "days": args.days,
                    "stability_fee_cents": fee_cents,
                    "insurance_fund_cents":
                        ledger.status()["insurance_fund_cents"]})
        elif args.cmd == "status":
            _print(ledger.status(args.vault_id))
    except LedgerError as exc:
        sys.exit(f"rejected: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

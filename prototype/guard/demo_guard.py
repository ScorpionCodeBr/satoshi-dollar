#!/usr/bin/env python3
"""Run the legacy unbuffered guard proof end to end; print verdicts.

Historical proof only (2026-12-18): this walks the retired
unbuffered form on test keys.  The policy guard is
``buffered_guard.BufferedGuardNode``, which refuses every act this
demo performs; nothing printed here funds or mints anywhere.

    python3 prototype/guard/demo_guard.py

Seven guard instances with separate durable state, deterministic
test keys, real BIP 340 signatures over re-derived statements, a
5-of-7 threshold the coordinator actually counts.  One canonical
vault ($10,000 at $90,000) goes through setup terms, the whole
21 x 603 bundle, an attack refund, an honest refund update, a
cooperative roll at +30%, settlement of the successor into escrow,
a fake burn, an honest distribution with two guards offline, a
restart that re-pays nothing, and a three-offline attempt that
cannot reach the threshold.

Emulation, labelled: one process, no network, no operators,
synthetic bundle adaptor bytes, observer-signed settlement and burn
evidence (the bridge is gap 7), signatures over policy statements
and not over tapscript sighashes.  Pure-Python Schnorr is slow; the
demo takes a minute or two and says so instead of mocking crypto.
No mainnet, no real funds, no token.
"""

import argparse
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import emulation  # noqa: E402

DAY = 86_400
CREATED = emulation.CREATED


def show(label, result):
    verdict = "APPROVED" if result["approved"] else "refused "
    reasons = sorted({r["reason"] for r in result["refusals"]})
    print(f"  {verdict}  {label}: {len(result['signatures'])} valid "
          f"signatures, {len(result['refusals'])} refusals"
          + (f" ({', '.join(reasons)})" if reasons else ""))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=None,
                        help="keep guard state here (default: temp dir)")
    args = parser.parse_args()
    root = args.state_dir or tempfile.mkdtemp(prefix="satd-guard-demo-")
    print("SATD guard policy -- local emulation, test keys, no funds")
    print(f"state: {root}\n")

    world = emulation.TestWorld()
    emu = emulation.GuardEmulation(world, root)
    setup = world.setup_request()
    vault = setup["terms"]["vault_id"]
    print(f"canonical vault {vault[:16]}...  "
          f"C = {setup['terms']['collateral_sats']:,} sats a side")

    assert show("setup terms (P0 attested, scripts re-derived, "
                "603 CETs recomputed)",
                emu.collect("setup_terms", setup, now=CREATED))["approved"]
    bundle = show("setup bundle (21 subsets x 603 outcomes, whole)",
                  emu.collect("setup_bundle",
                              {"vault_id": vault,
                               "entries": world.bundle_entries(vault)},
                              now=CREATED + 3600))
    assert bundle["approved"]
    body = bundle["statement"]["body"]
    print(f"           {body['entries']:,} entries, "
          f"{body['guard_signatures']:,} guard signatures; "
          "adaptor crypto is Rust wiring, not claimed")

    now = CREATED + DAY
    improved = world.refund_request(setup, 1, 7_200_000, now)
    improved["outputs"]["hp_sats"] += 1
    improved["outputs"]["escrow_sats"] -= 1
    assert not show("ATTACK refund one satoshi better for the HP",
                    emu.collect("refund_update", improved,
                                now=now))["approved"]
    assert show("refund update slot 1 at $72,000",
                emu.collect("refund_update",
                            world.refund_request(setup, 1, 7_200_000, now),
                            now=now))["approved"]

    now = CREATED + 2 * DAY
    roll = world.roll_request(setup, 11_700_000, now)
    diverted = dict(roll, hp_change_sats=roll["hp_change_sats"] + 100_000)
    assert not show("ATTACK roll diverting 100,000 sats of change",
                    emu.collect("cooperative_roll", diverted,
                                now=now))["approved"]
    rolled = show("cooperative roll at $117,000 (+30%, successor whole)",
                  emu.collect("cooperative_roll", roll, now=now))
    assert rolled["approved"]
    amounts = rolled["statement"]["body"]["amounts"]
    print(f"           new vault {amounts['new_vault_sats']:,} sats, "
          f"HP change {amounts['hp_change_sats']:,}, "
          f"top-up {amounts['topup_sats']:,}, fee {amounts['fee_sats']:,}")

    new_setup = roll["new_setup"]
    new_vault = new_setup["terms"]["vault_id"]
    now += 10 * DAY
    evidence = world.settlement_evidence(new_setup, outcome_index=61)
    observed = emu.observe(evidence, now=now)
    assert all(r["accepted"] for r in observed), observed
    escrow = evidence["escrow_sats"]
    print(f"  observed  successor settled at 0.8x: escrow {escrow:,} sats "
          "(observer-signed, gap 7 seam; amount re-derived)")

    fake = world.burn(new_vault, "demo-fake", 100_000,
                      secret=(99).to_bytes(32, "big"))
    assert not show("ATTACK escrow distribution against a fake burn",
                    emu.collect(
                        "escrow_distribution",
                        world.distribution_request(
                            new_vault, [fake], total_sats=escrow,
                            obligation_cents=1_000_000,
                            current_sats=escrow),
                        now=now))["approved"]

    burn = world.burn(new_vault, "demo-a", 400_000, holder=51)
    request = world.distribution_request(
        new_vault, [burn], total_sats=escrow,
        obligation_cents=1_000_000, current_sats=escrow)
    paid = show("escrow distribution, two guards offline",
                emu.collect("escrow_distribution", request, now=now,
                            online=range(1, 6)))
    assert paid["approved"]
    print(f"           holder paid "
          f"{paid['statement']['body']['outputs'][0]['sats']:,} sats "
          "pro-rata, fee external, change to the escrow")

    emu.restart(1)
    again = emu.nodes[1].escrow_distribution(
        world.distribution_request(
            new_vault, [burn], total_sats=escrow,
            obligation_cents=1_000_000,
            current_sats=request["change_sats"]),
        now=now)
    assert again["reason"] == "burn_evidence_reused", again
    print("  refused   same burn after guard 1 restarts "
          "(burn_evidence_reused)")

    second = world.burn(new_vault, "demo-b", 300_000, holder=52)
    three_down = show("escrow distribution, three guards offline",
                      emu.collect(
                          "escrow_distribution",
                          world.distribution_request(
                              new_vault, [second], total_sats=escrow,
                              obligation_cents=1_000_000,
                              current_sats=request["change_sats"]),
                          now=now, online=range(1, 5)))
    assert not three_down["approved"]
    print("\nFive of seven is the threshold in every line above: two "
          "offline still serves holders, three offline signs nothing, "
          "and no honest guard signed an attack.  What this does not "
          "prove is listed in prototype/guard/README.md.")


if __name__ == "__main__":
    main()

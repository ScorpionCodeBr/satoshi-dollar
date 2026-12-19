# WP5 regtest rehearsal

Signet acceptance (PHASE1_PLAN.md WP5) started 2026-12-14/15: both
wallets funded (20,000 sats each) and the WP1 test payment confirmed
(block 335217); the vault leg follows at a smaller notional. This
rehearsal runs the exact WP5 on-chain leg on a local regtest node,
where coins are free.

```
python3 prototype/regtest/rehearse_wp5.py
```

What it does, in a throwaway regtest datadir (deleted afterwards),
with test keys only (user secret 1, HP secret 2, oracle secret 3 —
public and worthless):

1. Derives the vault terms for both legs of the canonical roll
   chain via `satd-vault/examples/regtest_cet.rs` and checks them
   against the canonical satoshi numbers before any coins move.
   Same keys every leg, so every vault has the same funding
   address (Phase 1 shape; the legs are linked on-chain).
2. Mines regtest coins, funds user/HP wallets, imports the payout
   keys as `tr()` descriptors into separate key wallets, and has
   each side lock exactly C = 11,111,111 sats to the vault P2TR
   address in its own transaction (spec section 3), confirmed.
3. Negative control: the two-input CET for the +30% roll trigger
   (user 8,547,009 / HP 13,675,213 sats), adapted with an
   attestation for the neighbouring price step, must be rejected
   by `testmempoolaccept` (`Invalid Schnorr signature`). CETs are
   encrypted under the outcome adaptor point `T(m) = R + e(m)*P`
   (standard DLC construction, `satd-vault/src/oracle.rs`); only
   the attestation scalar for that step adapts them, and the
   oracle long-term secret is never revealed.
4. The same CET adapted with the attested step's scalar is accepted,
   broadcast, mined, and checked output by output (HP share minus
   the 212-sat fee, 212 vB at 1 sat/vB, fee from the HP share).
5. Roll 1: both sides re-lock C2 = 8,547,008 sats into vault 2
   (P0 $117,000) spending their CET payout outputs; the HP
   withdraws 5,127,793 sats as change.
6. Vault 2 settles at an attested $81,000 — on the nearest CET
   grid step, $80,730, not $81,000: user 12,386,969 sats
   ($10,033.44 at $81,000), HP 4,707,047 minus fee. This is the
   spec section 4.2 quantization error, measured on-chain.
7. Roll 2: both sides re-lock C3 = 12,345,679 sats into vault 3
   (P0 $81,000); the HP tops up 7,639,144 sats from its wallet.
8. Refund leg (dead-oracle timeout, spec sections 4.3/5.5): the
   refund co-signed at setup for vault 3 is non-final before its
   locktime height, accepted at the locktime, and confirms
   returning each side C3 minus its 106-sat fee share
   (12,345,573 sats, 212 vB).
9. Partial-funding leg (spec section 3 failure mode): the user
   locks C3 alone into a fresh vault and the HP never funds, so
   the joint refund and every CET spend a second UTXO that does
   not exist. The user's partial refund co-signed at setup is
   non-final before its locktime, then confirms returning
   C3 minus its 200-sat fee (12,345,479 sats, 111 vB), spending
   only the lone funding UTXO.
10. Chain accounting: HP net P&L on-chain is **-$188.19**, which
   decomposes as simulate.py's exact-price `roll_chain` figure
   (-$153.85) minus $33.44 CET quantization minus $0.90 HP-borne
   fees, residual $0.0028. WP5 acceptance must therefore check
   the quantized expectation, not -$153.85 to the cent.

First run 2026-12-12 (single +10% settlement): 12/12 checks.
Full roll chain 2026-12-13: 39/39 checks, height 109.
Roll chain + refund leg 2026-12-13: 45/45 checks, height 115.
Roll chain + refund + partial-funding leg 2026-12-13: 52/52 checks, height 123.
Plus net-split edge checks 2026-12-14: 55/55 checks, height 123 —
the floor CET (HP output omitted, 212-sat fee from the user, user
22,222,010 sats, 169 vB), a dust HP remainder folding into the
effective fee (requested 219,800, effective 220,022, HP 0), and a
mistyped `--wrong-outcome` refusing instead of building the good
CET. Printed splits are read from the built transaction's outputs;
re-doing `hp_sats - fee` beside it panicked at the floor.
Plus smaller-notional builder checks 2026-12-14: 59/59 checks —
an $8 mint at $90,000 sizes to 8,888 sats/side with the ledger's
vault_id for those terms, and a signed price spelling, an
uppercase txid, and a repeated `--mint-cents` each refuse
instead of building. The builder's canonical defaults ($10,000,
created 1_700_000_000) could never book on Signet: 11,111,111
sats/side is far above one faucet drip, and funding lands years
after the 24 h proposal window (stale-P0 refusal).

Plus external-oracle builder checks 2026-12-15: 63/63 checks — `regtest_cet cet`
with `--oracle-xonly/--oracle-nonce-xonly/--attestation` builds
under an announcement/attestation it did not create (the WP5
Signet shape -- `attest.py` owns the oracle key, the builder never
sees an oracle secret) after verifying the attestation over this
vault/step outcome message; a neighbouring-step attestation, a
partial option set, and `--wrong-outcome` combined with an
external attestation each refuse. Before this the builder could
only announce/attest with its internal test oracle (secret 3), so
the Signet CET could not be the one the real oracle unlocked.

What this does not prove: anything about Signet. Different chain,
test keys, no public broadcast, no oracle attestation from live
prices. The same builder (`regtest_cet cet <p0> <p1> ...` with the
external-oracle options) produces the CET for the real funding
outpoints.

## Non-designated subset and tails (gap item 2, 2026-12-18)

```
python3 prototype/regtest/rehearse_subset_tail.py
```

The rehearsal named in `prototype/coverage/DECISION.md` item 3.
The normal 5-of-7 oracle tier is a real FROST group; operators 1
and 3 are offline and subset (2, 4, 5, 6, 7) -- never the
designated first five -- announces nonce commitments under the v3
outcome message (tier and subset mask in the signed bytes) before
funding, the funding transaction is built and signed unbroadcast,
five setup-guard adaptor signatures and both party signatures are
made over its outpoint and verified by `coverage/guard_crypto.py`,
and only then is funding broadcast and the subset's attestation
aggregated. Three buffered vaults ($10,000 at P0 $90,000,
22,228,615 sats each) settle under that subset: grid index 151
(1.25x, 438 vB, outputs 8,888,888 / 13,332,094 / 5,115 / 1,278 /
240), tail-low (0.40x, 309 vB, holder 22,227,375 + 240 anchor)
and tail-high (9.0x clamped to the 8.0x split, 438 vB, outputs
1,388,888 / 20,832,094 / 5,115 / 1,278 / 240), each confirmed and
read back exact. Core refused four guards (grid and tail-low),
guard 6 from outside the setup set in guard 5's slot, the
designated subset's attestation scalar on the non-designated
point, each tail's witness on other splits (floor, 1.25x, 7.98x)
and a one-satoshi tamper on all three. One accepted control, by
design: guard 6 plain-signing the honest CET live replaces guard
5, because the leaf is any five of seven -- the fixed setup set is
an off-chain bundle rule, not a Bitcoin rule.

Run 2026-12-18, Bitcoin Core 32.1.0 regtest: **26/26 checks, Core
accepted 4, rejected 11**, height 107, 99.9 s wall on a loaded VM
(pure-Python FROST). Limits, in the script: trusted-dealer test
group in one process, three signed entries not a whole 21 x 603
bundle, no distributed DKG/announcement transport/provenance or
Rust bundle producer, fund script a test key. Regtest only, no
real money.

## Funding v2 builder end to end (items 1/2/4, 2026-12-18)

```
python3 prototype/regtest/rehearse_funding_builder.py
```

The residue named in `prototype/funding/README.md` ("no regtest
rehearsal of this builder has run"). `funding_v2.py` itself -- freeze,
verify whole, publish, fund -- over confirmed P2WPKH coins in two
Core wallets: buffered terms ($10,000 at P0 $90,000, 6,393-sat buffer,
real escrow/payout/fund scripts, seven pinned guard keys), the frozen
joint transaction (22,228,615 vault at vout 0 / 492,486 user change /
398,880 HP change / 240 anchor, 2,001-sat fee, 210 non-witness bytes),
the bundle verified whole against that outpoint before any coin moves
(12,663 entries, 603 CETs byte for byte, 602 distinct, 1,204 real
party signatures, real terms-hash signatures, initial refund with all
nine setup signatures), a local injected publication receipt, then
funding broadcast and mined at 264 vB with the txid the bundle signed
against intact, and the bundle's own initial refund spent after its
slot-0 locktime (maturity + 14 days, by mocktime) at 438 vB, outputs
11,111,111 / 11,109,871 / 5,115 / 1,278 / 240 + 1,000 fee, exact.
Core refused the unsigned frozen bytes, one-party signing, a
one-satoshi tamper after signing (signature verdict, inputs still
unspent), the refund as non-final before its locktime, four guards,
and the same refund after confirmation; it accepted guards 3-7 as
well as the broadcast 1-5.

Run 2026-12-18, Bitcoin Core 32.1.0 regtest: **22/22 checks, Core
accepted 3, rejected 6**, height 116, 62.4 s wall on a loaded VM
(txids vary per run: terms are created at the chain's block time and
the wallet keys are fresh). The exact seams, in the script: the
builder builds no witness, so `fund()`'s broadcaster receives unsigned
bytes and input signing is an external wallet act (here the two Core
wallets); and the 63,315 guard adaptor signatures are the labelled
hash-tag doubles of the funding tests, because no producer announces
and signs 21 x 603 oracle points yet -- a session with no verifier is
shown failing closed, and this rehearsal never claims a vault whose
guard adaptor signatures nobody checked is safe to fund. No CET
settlement here (that shape is `rehearse_subset_tail.py`), no transport
or confirmation tracking; the anchor it only created is spent in the
next rehearsal. Regtest only, no real money.

## Stuck funding, CPFP-bumped (`rehearse_funding_cpfp.py`)

The same builder's transaction frozen at 300 sats (264 vB,
1.14 sat/vB), signed by both wallets and left unconfirmed, then bumped
the only way that does not orphan the pre-signed bundle: a child
spending the 240-sat P2A anchor (`funding/funding_cpfp.py`). Run
2026-12-18, Core 32.1.0: **13/13 checks**, height 103, 25.1 s on a
loaded VM. Core refused a v3 child over the v2 parent
(TRUC-violation); accepted a stranger's final-sequence anchor-only pin
(66 vB, the anchor's whole 240 sats — a bare OP_RETURN child is
61 bytes and was refused tx-size-small, so the builder pads it); then
accepted the honest child replacing that pin (151 vB, bumper's own
200,000-sat coin, 50,000-sat fee, RBF-signalling, empty anchor
witness), priced the package whole at 50,300 sats over 415 vB
(121.2 sat/vB; 50 sat/vB would have needed 20,450), and confirmed
parent and child in one block with the funding txid unmoved and the
22,228,615-sat vault exact and live. The uncomfortable verdict is
kept: despite final sequences, Core's full-RBF mempool accepted a
party double-spending its own funding input — an abort, never a steal,
and the design text no longer claims otherwise. Limits: blocks are
made by hand, so no live fee market and no package relay between
nodes; the parent was above minimum relay; only the anchor-only pin
was replaced, a large or descendant-chained pin is untested; the bundle
is not rebuilt here (the builder rehearsal owns it) — what survived is
exactly what it commits, txid and vault output.

## Guard migration witnesses, executed (`rehearse_migration_sighash.py`)

```
python3 prototype/regtest/rehearse_migration_sighash.py
```

The verdicts `guard/migration_sighash.py` named as a node's --
script execution, sigop budget, relay -- on the Python guard's own
acts, not the Rust builder's roll above: custodied ledger, successor
bundle verified whole, exact bytes re-derived, sighashes from the
signing plan, witnesses from the module untouched. One labelled
injection: the test fixture invents funding txids, so the driver
first creates the coins it describes on chain (guarded vault
22,228,615 sats at vout 0, declared P2TR top-up 10,607,822 at
vout 1, holder escrow 800,000, 3,000-sat fee top-up), reads them
back with `gettxout` exact, and hands the real txids in before any
act is built -- prevouts chain-verified here, not claimed. Run
2026-12-18, Core 32.1.0: **14/14 checks, Core accepted 2, refused
5**, 84.5 s wall on a heavily loaded VM (14.1 s user CPU; the pure
Python Schnorr of the ledger and witnesses is the cost, Core's own
verdicts were 6--412 ms including CLI process starts). Refused, all
`mempool-script-verify-flag-failed`: every signature over a top-up
mis-stated by one satoshi (Invalid Schnorr signature -- the failure
the module exists to make visible), the top-up unsigned, four guards
where the leaf demands five (OP_VERIFY), 1,000 sats moved from the
successor to the change after signing, and the escrow sweep below
quorum. The refused variants are hand-assembled because the module
refuses to assemble them, checked and labelled. Mined and read back
exact: the roll at Core's 525 vB, the module's 525 vB and the
claimed 525 vB, 1,000-sat fee (1.904 sat/vB), 1,179 witnessed
bytes, outputs [20,207,832, 12,121,212, 5,115, 1,278, 500,000], old
coin and top-up spent; and the two-leaf escrow sweep, 312 vB both
ways, 3,000-sat fee, 65-byte control block with the CLTV fallback
as sibling, 800,000 sats preserved under the current set. No defect
in the module was exposed. One observation kept: the sweep's fee
top-up is the fund script, an untweaked output key signed directly,
and consensus accepts it -- the tweak is wallet convention, not a
script rule. Bound: the driver holds every labelled test key and
plain-signs the plan, so this proves the transactions, not the guard
act under decision memory that should produce the signatures;
script-path top-ups stay refused, blocks are made by hand, no fee
market, no relay between nodes, no second rotation mid-drain.
Regtest only, no real money.

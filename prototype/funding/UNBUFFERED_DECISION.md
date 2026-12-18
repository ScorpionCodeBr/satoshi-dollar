# Council decision: the unbuffered funding form is refused, not verified

2026-12-18, items 2/4 residue in `AUDIT_REMEDIATION_2026-12-17.md`:
"the unbuffered form remains txid-only and is labelled not verified",
with the choice left to the internal technical council — (a) refuse
the txid-only unbuffered path in funding v2 for good, or (b) verify
it whole, the way the buffered form is verified. This is that
decision, with the numbers it rests on. Every number below was
produced by running the code in this tree; the tests named at the end
keep the load-bearing ones true.

**Decision: (a), and one satoshi stricter than (a) as stated.** The
terms gate requires the buffer to *equal* the policy amount for the
collateral (300 bps/yr for the seven-day cycle, ceiling), so zero,
shrunken and inflated buffers are all refused before any plan, bundle
or signature exists. The independent verifier refuses the same
declarations by its own arithmetic.

## What the old path actually did (reproduced before the fix)

Canonical terms (`P0` 9,000,000 cents, mint 1,000,000 cents,
`C = 11,111,111` sats/side), the txid-only envelope carrying 601
garbage CET txids (hashes of counters) and a garbage refund txid,
shape-checked entries and the injected test verifiers: summary
labelled `not_verified_unbuffered_txid_only`, then published, then
**state `funded`, 22,222,222 sats at vout 0**. The label was honest;
the state machine still moved. A label is not a gate, and the last
gate before broadcast is exactly where a downgrade path does its
damage — every other check in this builder exists because "the caller
was warned" funded something anyway (the party-less buffered bundle,
2026-12-18, is the same lesson one round earlier).

## Why (b) loses: a verified unbuffered vault is accepted nowhere

Verifying the form whole is buildable — the Rust `cet_tx_v2` form
re-derived in Python, escrow and HP scripts in the terms, 601
distinct transactions, the party set `party_signatures.py` already
knows the shape of, the unbuffered initial refund, its own attacks.
It would produce a byte-perfect vault that:

1. **The guards will not sign.** (Correction, later 2026-12-18: this was false in the guard when written -- the buffered node inherited all six unbuffered acts and really signed one; the form is now retired fail-closed in the guard, see `prototype/guard/README.md`.) The buffered guard policy
   (`prototype/guard/buffered_guard.py`) requires the buffer to equal
   the published rate's satoshis for the collateral and cycle: "a
   pair cannot guard-sign a zero, shrunken or inflated buffer". The
   63,315 guard adaptor signatures an unbuffered bundle needs do not
   exist under the wired policy, at any price.
2. **The engine will not mint against.** `activate_vault` refuses a
   buffer below the cycle's required amount ("underfunds the
   cycle"), and the roll refuses an underfunded successor the same
   way. No SATD and no BULL2 are ever issued against the lock.
3. **Pays nobody to hedge.** The buffer is the fee circuit, not
   decoration: canonical, 6,393 sats per cycle (5.75 bps of
   collateral), split at the peg 5,115 sats to the hedge provider and
   1,278 to the fund (the Rust peg vector). At zero, the HP's
   stability income is exactly 0 and the fund's is exactly 0, while
   rolls are free to holders by design — the unbuffered vault is the
   product with its revenue removed, kept alive only as a second
   transaction form to verify, rehearse and keep in parity forever.

A verifier for a form no subsystem accepts is invisible depth with a
maintenance bill: two CET forms, two refund forms, two party-set
wrappers and two admissibility gates, one of which must never be
used. The honest scope cut is the refusal.

## Why exact, not merely nonzero

Refusing zero alone would have been theatre. Measured on the
canonical vault at the declared 1,000-sat CET fee, through
`coverage/buffered_coverage.expected_cets`: buffers of 0, 1, 330,
1,000 and 1,652 sats settle in 601 distinct transactions (refused by
the admissibility gate), but **1,653 sats settles in 602** — and so
does everything above it, 6,392 and 100,000 included. Before this
gate the builder accepted buffered terms at 1,653 sats whole: 25.9%
of the 6,393 policy buffer, the HP and fund shorted by three
quarters, every form check green. That is the downgrade with better
manners, and it is the hidden flaw this round found beside the named
one. The guard already signs only the exact amount; funding now
enforces the same amount at the last gate, because the guard hook
here is injected and a builder that trusts its hook for the economics
has no economics of its own.

The constants are the guard's, restated and pinned: 300 bps/yr
(guard policy and engine default agree), seven days (one
604,800-second vault life), ceiling arithmetic imported from
`buffered_coverage.stability_buffer_sats` in the builder and restated
in `verify_funding.py`, which imports nothing from the builder.
Changing the rate remains a policy change in the guard; the pinning
test fails until funding moves with it, so the gates cannot drift
apart silently. No new exclusion is created: a vault too small for
its policy buffer to settle in 602 distinct transactions was already
refused at guard setup and at bundle verification, and still is, with
the count named.

## What this does not close, named

- **The unbuffered artifacts remain, as proofs.** Rust `cet_tx_v2`
  and the guarded regtest rehearsals, the unbuffered guard policy
  (`guard/guard_policy.py`, which still re-derives that form; its
  per-burn redeem fee was ceiled on 2026-12-18 so 999-cent slicing
  dodges nothing, while the buffered form keeps its own cumulative
  rational in satoshis -- the two agree on the rate, not to the
  satoshi), the combined-coverage points both forms share,
  and the unbuffered shape in `party_signatures.py`. Nothing in
  funding reaches them; the unbuffered guard policy was retired later on 2026-12-18 (one form, fail-closed; legacy proofs labelled unreachable).
- **The terms hash did not move.** The buffered trailer is byte for
  byte as wired, so refusing a form changed what funds, not what any
  buffered signature commits.
- **Rate negotiation is not a funding feature.** The engine's rate is
  a per-cycle parameter with a 300 bps reference default; the guard
  pinned it, and this gate follows the guard. A negotiated rate that
  the guards sign is a policy decision above this module, and it
  would arrive as pinned constants moving together, never as a
  request field.
- Producer, announcement provenance, and escrow script derivation
  in Rust remain item 4's open list. The builder's regtest rehearsal
  ran on 2026-12-18 (22/22, funding mined and its initial refund
  spent), with named seams: no witness in the builder and guard
  adaptor signatures as labelled doubles.

## Evidence

`prototype/funding/tests/test_funding_v2.py`, class
`UnbufferedRefused`: zero / 1 / 330 / 1,652 / 1,653 / 6,392 / 6,394 /
100,000 sats, a bool, a negative, and terms with no buffer named are
all refused by name; the amount follows collateral at three other
price/notional pairs against ceiling arithmetic restated in the test,
one satoshi either side refused; the 1,653-sat form is enumerated
admissible (602 distinct, 1,652 giving 601) so the exactness is
proved necessary, not asserted; the independent verifier refuses the
same declarations and a declaration that omits the buffer; the rate
and cycle are pinned to the guard and engine sources, including the
two sentences this decision rests on. The whole funding suite now
runs on the one real form — the state machine, replay, bundle attacks
and byte tampering are tested against signed buffered bundles, not a
txid-only harness. Signet/test design only: no mainnet, no real
funds, no token.

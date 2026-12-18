# Council decision — what a guarded CET is adaptor-locked to (2026-12-17)

Gap 2 of `AUDIT_REMEDIATION_2026-12-17.md`: subset coverage was computed
on the 301-step core grid, the guarded regtest proof used one oracle key
and one 603-outcome grid, and "which tier's outcome a guarded CET is
adaptor-locked to is a design decision not yet made." This is that
decision, taken as an internal technical council decision with numbers
run from `combined_coverage.py` / `measure_setup.py` in this directory.
It is reversible: nothing is funded, and the wiring below has not landed
in Rust or the FROST transport yet.

## Decision

**A guarded CET is adaptor-locked to the normal 5-of-7 tier only, over
all 21 signer subsets and all 603 tailed outcomes, with exactly five
guard adaptor signatures per adaptor point from one fixed setup guard
set.** The 6-of-7 stress tier keeps signing price evidence (booking
rule, mint pause, audit trail) and gets no CET grid.

## Why, in three checked facts

1. **Transactions do not multiply.** User and hedge provider plain-sign
   the CET; guards adaptor-sign it (`GUARDED_VAULT.md` step 3). The
   transaction names no oracle, tier or subset, and the tails pay the
   grid ends' splits, so every plan below settles the same **601
   distinct CET transactions** at the same measured weights. Subsets
   multiply off-chain adaptor points and signatures only. The earlier
   "8,428 CETs per vault" phrasing counted grids of points as
   transactions; on the tailed grid that shape would be 16,884 points
   over 601 transactions. **Form note (same day, item 1):** 601 is
   the UNBUFFERED form this decision enumerated. The buffered Rust
   CETs (`satd-vault/src/buffered.rs`) have **602** distinct
   transactions, because tail-low no longer equals the floor step.
   Both numbers are true, per form. **Update (same day, items
   1/2/4):** `buffered_coverage.py` in this directory is that
   verifier — 21 subsets x 603 outcomes plus the 603 CET
   transactions byte for byte against the Rust form, 602 distinct
   enforced as an admissibility gate — and the funding builder calls
   it, so `2C + buffer` funds through the check or not at all. A
   buffered authorized-txid set elsewhere must still enumerate 602,
   never reuse 601; the Rust/FROST wiring below remains open.
2. **A stress CET grid buys no L1 security.** `threshold_policy.py`
   already proves the point: the normal grid exists for every funded
   vault, so five colluding operators can confirm a normal CET during a
   circuit breaker whatever other grids exist. A breaker cannot raise
   the L1 threshold of a funded vault. Stress-locked CETs would add 7
   subsets, 4,221 points and a second release surface, and remove no
   attack. Dropping them also fixes liveness in the bad case: with two
   operators offline a stress grid cannot book at all, while the normal
   grid still settles the L1 exit during a breaker (booking may freeze;
   the exit does not).
3. **Five guard signatures per point, not seven.** The leaf needs at
   least five. The signatures exist and are verified whole before
   funding, and the attestation scalar completes them later with nobody
   live — an offline guard cannot strand a pre-signed signature. A
   guard refusing at setup is replaced before funding, when replacement
   is free. Seven signatures per point insure against nothing the
   whole-bundle verification does not already catch. Live guard liveness
   still governs escrow distribution and refund updates, as before.

## Numbers (enumerated by `measure_setup.py`, 2026-12-17)

Raw bytes are object-size floors (33-byte points, 65-byte adaptor
signatures, 66-byte nonce commitment pairs), not a wire format.
"Published" is points + guard signatures; nonce commitments are setup
data the signers and guards need to derive and check the points.

| Plan | Grids | Points | Guard sigs | Nonce pairs | CET txs | Failures | Raw setup | Raw published |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Chosen: normal, all subsets, 5 guards** | 21 | 12,663 | 63,315 | 63,315 | 601 | 2 | 8,712,144 B | 4,533,354 B |
| Naive: normal+stress, 7 guards | 28 | 16,884 | 118,188 | 88,641 | 601 | 2 | 14,089,698 B | 8,239,392 B |
| Normal, all subsets, 7 guards | 21 | 12,663 | 88,641 | 63,315 | 601 | 2 | 10,358,334 B | 6,179,544 B |
| One-failure cover (4 subsets) | 4 | 2,412 | 12,060 | 12,060 | 601 | 1 | 1,659,456 B | 863,496 B |
| Digit decomposition 25x25 | 21 | 12,663 | 63,315 | 5,250 | 601 | 2 | 4,879,854 B | 4,533,354 B |
| Designated subset (v2 shape) | 1 | 603 | 3,015 | 3,015 | 601 | 0 | 414,864 B | 215,874 B |

Measured times, labelled exactly: whole-bundle structural verification
of a full synthetic bundle (12,663 entries) took 0.4 s wall on a shared
CPU; pure-Python BIP-340 signing (`satd-oracle/bip340.py`) measured
162.9 ms CPU per signature over 20 samples, at which rate 63,315 guard
signatures are 171.9 single-core minutes, 34.4 minutes per guard in
parallel. That is a prototype upper bound, not the Rust
`sign_guard_adaptor` path, whose per-signature time was **not** measured
in this round and must be measured when the wiring lands. Setup data of
about 8.7 MB raw per vault per weekly cycle is the honest cost of real
two-failure tolerance; it is data availability and computation, never
L1 fees — one CET confirms.

## Rejected alternatives

- **One-failure cover**: 5.25x cheaper and breaks the advertised
  tolerance. With two operators offline some failure sets strand the
  vault until the refund. Recorded as the fallback if setup data ever
  becomes the binding constraint, with the label changed to match.
- **Digit / geometric decomposition**: priced at its best case above. It
  shrinks announcements (63,315 to 5,250 nonce pairs) and touches
  neither guard signatures nor the published bundle, because every CET
  of every subset still needs its own signature under its combined
  point. In exchange it needs a threshold digit-DLC security argument
  nobody here has written (concurrent pre-announced sessions, unused
  digit combinations, equivocation across digits). Future optimization
  of the smaller term, not a remediation-round construction.
- **Individual oracle keys**: an adaptor point completes with one
  scalar. Locking to any one operator is 1-of-7 — one operator unlocks
  any outcome. Subset-sum points over individual announcements are the
  same 21 subsets with new aggregation cryptography in place of FROST.
- **Epoch / per-vault DKG nonce**: unchanged from `subset_coverage.py` —
  the global version leaks the group secret by subtraction, the
  per-vault version is an unwritten construction. Not reopened here.

## What this round built and proved

`combined_coverage.py`: the 603-outcome grid mirrored from Rust (a test
parses the Rust constants, so drift fails), exact price mapping checked
against the Rust vectors and a brute-force nearest oracle, the whole
committed set (21 x 603), `outcome_message_v3` binding tier and subset
mask — the Rust `outcome_message_v2` binds neither, which was harmless
with one grid and is an auditability hole with 21 — and
`verify_bundle`, which refuses a missing subset, a missing tail, a
duplicate, an off-grid outcome, a stress subset, a reused adaptor
point, and guard-set defects. Tolerance is proved by enumerating every
failure set and by agreement with the earlier separate
`subset_coverage.py` proof, including that dropping any single subset
breaks two-failure tolerance. `EvidenceBurnStore.burn_outcome` already
keys on `vault:tier` with no subset, so one released outcome across all
21 grids is existing behaviour once callers pass the 603-outcome index
instead of a 301-grid step.

## What remains of gap 2 (not claimed)

1. Port `outcome_message_v3` into Rust `guarded.rs` and the FROST
   outcome path (`outcome_v2.py` announces 301 steps for one designated
   subset today); announce 21 subsets x 603 outcomes.
2. Wire the bundle builder: FROST announcements -> adaptor points ->
   five Rust guard adaptor signatures each, before funding. The
   verification half closed 2026-12-17 (`guard_crypto.py`): every
   guard signature checked over its CET's real BIP-342 sighash under
   the re-derived leaf, musig2 equation, announced point pinned per
   (subset, outcome) because the equation alone cannot see a whole
   entry moved between subsets; buffered bundle and funding hook
   wired, bytes locked to a Rust-printed vector. What remains of
   this item is the producer and the provenance: FROST v3
   announcements to pin the points from, the Rust bundle builder
   signing 63,315 signatures (its time still to measure then, not
   extrapolated now). The unbuffered funding form was refused by
   council decision 2026-12-18 (`funding/UNBUFFERED_DECISION.md`),
   so no txid-only envelope remains to wire. The parties' plain CET
   signatures closed 2026-12-18
   (`party_signatures.py`): format and whole-set verification, one
   BIP-340 `SIGHASH_DEFAULT` pair per distinct transaction over its
   real tapscript sighash — 602 buffered, 601 unbuffered, the
   shared tails exact — leaving the Rust producer and the funding
   envelope field/hook, named there. Announcement provenance
   closed 2026-12-18 (`announcement_provenance.py`): seven
   identity-signed canonical nonce lists (vault, v3 set, epoch,
   `P0`, window bound), every point re-derived with the frost
   module's own binding factors over the v3 message and wired into
   the funding hook with no caller-injected points; real FROST
   sessions as oracle, whole gate 251.6 s CPU in stdlib Python.
   What remains of this item is the distributed producer/transport
   and the Rust bundle builder with its signing time.
3. A regtest rehearsal settling a CET from a non-designated subset
   (two operators offline) and a tail outcome under that subset.
   Run 2026-12-18 (`prototype/regtest/rehearse_subset_tail.py`,
   Bitcoin Core 32.1.0, 26/26): subset (2, 4, 5, 6, 7), grid 151,
   tail-low 0.40x and tail-high 9.0x clamped to 8.0x confirmed
   exact, 4 accepted (including the declared live-guard control),
   11 refused. Trusted-dealer test group, three entries not a whole
   bundle; distributed DKG, announcement provenance and the Rust
   producer remain items 1-2 above.
4. Spec text: `DLC_ORACLE_SPEC.md` section 5.1 still gives each tier its
   own CET grid; the integrator should record this decision there and in
   the remediation record. Stress-tier booking rules are unchanged.

Signet/test design only: no mainnet, no real funds, no token.

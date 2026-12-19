# Changelog

All entries are design, simulation, Signet test-coin, or local
emulation work. No SATD token has ever been deployed, no mainnet
contract exists, and no real funds have ever been involved. Dates
are commit dates; details live in the linked documents and in git
history.


## 2026-12-18 — Memoised consensus, burn store dated, migration mined, guards sign under memory, booking door wired

- **Memoisation and fsync** (gap 3, partial): per-actor bounded BIP340
  memo, equivalence counted (0 calls after ingest against 21, offer
  3.288 CPU s to 0.001 s, 2,000-signature flood bounded), no constant
  changed. Fsync room proved only for a young burn store: 0.821 s
  fresh, 82.603 s at a year of hourly sessions -- nothing prunes the
  store; a dated liveness defect, store design named.
- **Migration in Core regtest** (gap 5, partial): 14/14, roll mined at
  exactly 525 vB and 1,000 sats, escrow sweep 312 vB, five Core
  refusals including the one-satoshi mis-stated top-up. Transactions
  proved, plain-signed keys; the guard act is the next entry.
- **Signing under decision memory** (gap 5, partial, labeled
  emulation): one immutable decision per input outpoint, no caller
  sighash, equivocation/restart/corrupt memory refused. A replaced
  guard has no witnessed path -- retained-key memory named.
- **Booking door and shape** (partial): mint, engine claim and escrow
  funding verify strict wire before any mutation when wire is
  presented; no upstream supplier yet. Shape alignment priced over
  603 outcomes with named losers (bridge fee 212 is under 0.5 sat/vB
  for the real 438 vB CET) -- the author's decision, option A
  recommended.
- 0 of 8 closed without qualification; nothing deployed, no real funds.

## 2026-12-18 — Skew and tail priced, top-ups signed, correspondence not synthesis, crash lag bounded

- **Skew, broadcasts, handshake tail, offer build** (gap 3, partial):
  2 s skew counted once, broadcasts parallel against one I/O deadline
  (a dead peer no longer starves the honest), accept tail a priced
  4.158 s grace with no ghost mutation, and the uncounted 3.392 CPU s
  offer build charged -- a liveness defect. Phase about 4.555 s, I/O
  about 1.139 s, reserve exactly 60; fsyncs have no proven room.
- **Migration sighashes and witnesses** (gap 5, partial, labeled
  emulation): tapscript and key-path sighashes pinned to the official
  BIP-341 vectors, every input verified including the top-up owner the
  exact bytes had hidden unsigned (one satoshi mis-stated would have
  killed the guards' signatures), roll 525 vbytes at 1.904 sat/vbyte.
  Correction: a Bitcoin Core v32.1.0 node is present here, outside
  `PATH` -- regtest is a viable named round, not unavailable.
- **Bridge to wire decided** (DECISIONS 6, partial): a verified
  correspondence, never a synthesized transaction; adapter proved on
  the real producers, no production caller yet, the bridge reader
  bounded (size cap, boolean version, NaN, recursion), and the
  3-output bridge CET against the 5-output wire settlement refused by
  name.
- **Crash execution lag** (gap 8, partial): endogenous lag bounded by
  real March 2020 volume -- one vault an hour late, worst 0.8061, hurt
  more than a hundred at once; a thousand worst 0.9013 -- and the crash
  book proved constructively not identifiable from closes and volume.
  Source E not adopted.
- Merged-tree verification, contended CPU: skew/broadcast/tail 11/11,
  the two heavy replacement tests rerun and passed 2/2 (224 s),
  migration sighash 8/8, whole txformat suite 39/39, crash lag 13/13;
  counts by loader, and the whole check_docs finished, 0 failures
  (203 s contended). Full frost, guard and backtest suites, cargo,
  regtest and contracts not rerun here, claimed as nothing more.
  Code-only queue items 1-8: 0 of 8 closed without qualification, 8
  partial; limits 9-11 unchanged. Nothing deployed, no real funds, no
  mainnet.

## 2026-12-18 — Grace counted in the reserve, version signed, successor bundle verified, liquidity with a book

- **Collect grace in the sum, coordinator driver** (gap 3, partial):
  the uncounted graces made a worst epoch 67.456 s against the 60
  claimed; counting all four, phase about 5.978 s (was 7), I/O about
  1.494 s, reserve exactly 60, oracle waits spanning the coordinator
  timeline (an unselected oracle's 7 s against a 28.4 s signing was a
  liveness defect at any numbers), and the coordinator epoch driven
  back to back over real loopback TCP. Epoch skew, serial broadcasts,
  accept tail and operator hardware stay named.
- **Version signed int32 everywhere** (txformat D7, partial): the
  unsigned readers were the wart, not `btc_proof`; Python and Solidity
  pinned at the boundaries, txid unmoved, rehearsals parsing before
  splicing, the tracker keeping witness stacks it does not verify.
  Bridge-to-wire unification still not decided.
- **Buffered successor bundle, exact migration bytes** (gap 5, partial,
  labeled emulation): successor verified whole at the attested price,
  old terms bound to the inventoried coin, 12,663-entry bundle and 603
  CETs byte for byte, exact bytes inside the signed custodied act,
  about 691 ms CPU, hostile sizes refused by declared ceilings.
  Sighashes, witnesses, regtest and a second rotation named.
- **Liquidity with a book, a fourth present source** (gap 8, partial):
  one calm real snapshot per venue, fees excluded, never consolidated
  -- 100 mints single-digit bps, 1,000 through one door 22 bps to 77%
  by venue, capped depth a lower bound; crash-minute depth unmeasured.
  Source E, not C and not adopted: 18 of 29 refused March 2020 hours
  rescued, none lost. Adoption is the author's decision.
- Merged-tree verification, contended CPU: collect grace 10/10, slot
  deadlines 13/13, txformat parity 26/26, buffered migration 2/2,
  liquidity book 13/13; coordinator-driver TCP tests, full suites,
  cargo, regtest, contracts and whole check_docs (timed out at 300 s
  under contention; counts by new-test diff) not rerun here, claimed
  as nothing more. Code-only queue items 1-8: 0 of 8 closed without
  qualification, 8 partial; limits 9-11 unchanged. Nothing deployed,
  no real funds, no mainnet.

## 2026-12-18 — Frozen parsers strict, collect grace derived, migration in custodied memory, frozen accrual quantified

- **Frozen transaction parsers strict, caps by layer** (txformat
  D6/D9/D10 plus the frozen D5/D8 residues, partial): marker refused
  by name, consensus shape at every parser, witness commitment 38
  bytes or more everywhere, the witness assembler parsing before it
  splices; 100,000 bytes frozen/CPFP/assembler, 4,000,000 chain
  evidence, the oracle uncapped on purpose, Solidity bounded by
  gas; all six encoders writing the 8-byte form. A 150,064-byte
  hostile script refuses in 0.0010-0.0013 ms, a 4.1 MB blob 12.3 ms
  before against 0.0013 ms after. Signed version, rehearsal splices,
  the tracker's discarded witness and bridge-to-wire stay named.
- **Collect grace derived from priced CPU** (gap 3, partial):
  verification outside the lock refused with a measurement (one GIL,
  seven threads the same CPU), duplicate CPU cut instead, no
  verification dropped; seven partials 2.564 to 1.415 CPU seconds,
  grace the larger of the I/O timeout and half again the handler's
  CPU (partials 2.123 s), the 0.814-second pre-deadline bound now
  0.0 at the measured numbers. `policy_fits_reserve` counting no
  grace (0.456 s a worst epoch), no coordinator driver and the
  accept tail stay named.
- **Migration acts in custodied decision memory** (gap 5, partial,
  labeled emulation): the node signs the head, never the act; a
  retired key records nothing; restart re-proves every quorum and
  receipt, linear in acts; below quorum refused with no flag;
  65,536-act ceiling. Roll about 1,354 ms CPU, four-act restart
  about 4,558 ms, a 4,097-coin hostile inventory refused by count.
  Buffered successor bundle, bytes, sighashes and regtest named;
  successor and below-quorum recovery still the author's decisions.
- **Frozen accrual quantified, not decided** (gaps 1/7, partial):
  cents-par in a crash wants 480 satoshis against 368 of presigned
  room at half price, a release price is a timing option, entry
  price 240 always, five sources priced (reserve 2.07 vaults'
  fund coins a recovery); a recommendation recorded and not
  adopted, the mechanism built default-free and unwired. The rule
  and source are the author's decision, needed before accrual is
  wired; the wired bridge never accrues. Also fixed, declared:
  `verified_bonds.py` registering `chains.py` in `sys.modules`, the
  fresh-import defect that errored one funding test on the base.
- Merged-tree verification, contended CPU: txformat parity 24/24,
  the base-erroring funding test 1/1 after the fix, accrual verdict
  10/10, collect grace 10/10, custodied migration 6/6, real-TCP
  round-0 socket 7/7, whole check_docs green after fixing the
  txformat suite's omission from CONTRIBUTING; full suites, cargo
  and regtest not rerun here,
  claimed as nothing more. Code-only queue items 1-8: 0 of 8 closed
  without qualification, 8 partial; limits 9-11 unchanged. Nothing
  deployed, no real funds, no mainnet.

## 2026-12-18 — Canonical transaction parsers, guarded bridge ids, signing CPU priced, vault migration

- **Canonical varints and consensus shape at the owners**
  (txformat D1-D8, partial): tribunal reader, confirmation tracker
  and anchor-CPFP verifier refuse non-canonical varints, wrong
  segwit flags, duplicate outpoints, superfluous witness and
  over-supply values by name; the anchor child broadcasts only with
  one declared, exactly-empty anchor input. Frozen-form parsers,
  D6/D9/D10 stay named residues; parity tests and table updated in
  the same round (23/23).
- **Bridge id byte-order boundary** (gap 7, partial): stored ids
  deliberately unflipped (hashed inputs, signed sets, nullifiers,
  checkpoints), typed and labelled ids, a display-order copy
  refused by name instead of a silent `None`. Bridge-to-wire
  unification stated, not taken; no L2 chosen.
- **FROST signing CPU priced** (gap 3, partial): at most 1.049 CPU
  seconds an oracle at seven selected, the offer's second quorum
  verification charged, worst measured terms 5.489 of the 11-second
  allowance; the collect grace does not fit a deadline pile-up
  (0.814-second bound, named fixes). Liveness, never a wrong
  signature.
- **Vault migration at a guard rotation** (gap 5, partial, labelled
  emulation): no quorum moves a live vault alone, vaults drain at
  the natural roll or settle, escrows swept by the old quorum on
  the original fallback clock, inventory signed five-of-old-epoch,
  retirement only at zero; custodied wiring named, successor and
  below-quorum recovery still the author's decisions.
- Merged-tree verification, contended CPU: targeted fronts 8/8, 5/5,
  13/13, 13/13, 10/10, 5/5 and parity 23/23; full suites, cargo and
  regtest not rerun here, claimed as nothing more. Code-only queue
  items 1-8: 0 of 8 closed without qualification, 8 partial; limits
  9-11 unchanged. Nothing deployed, no real funds, no mainnet.

## 2026-12-18 — Fund coins swept, hostile frame off the lock, guard rotation, transaction formats measured

- **Presigned fund coins into the reserve, exact** (gaps 1/7,
  partial): coins derived from the exit log, never presented, swept
  in batches by a confirmed transaction into one reserve output,
  conservation to the satoshi, replay re-proved at load; the frozen
  unresolved accrual stays frozen by test, its verdict rule named.
  Merged-tree verification: fund sweep 8/8, hostile-frame ceiling
  8/8, guard-set rotation 8/8, txformat parity 23/23; full suites,
  cargo, regtest and whole check_docs not rerun under CPU contention,
  claimed as nothing more.
- **Hostile frame ceiling** (gap 3, partial): zero signature
  verifications under the driver lock (2.27 CPU s to 0.3 ms maximum),
  capped records refused before crypto, forged-first deciding the
  identical honest root, memo partitioned so flood cannot evict
  honest answers; gossip priced and does not fit the 60. FROST
  signing CPU stays named.
- **Guard-set rotation mechanism** (gap 5, partial): 5-of-7
  certificate at the witnessed boundary, fresh keys, decision memory
  bridged so a successor cannot re-sign an act; who chooses a
  successor and below-quorum recovery remain the author's decisions,
  vault scripts still pin the old set on chain.
- **Transaction-format parity oracle** (new `prototype/txformat`):
  three formats plus an absence, agreements pinned on real bytes,
  eleven named divergences -- non-canonical varints in the tribunal
  reader and anchor-CPFP verifier first. No adoption invented.
- Code-only queue items 1-8: 0 of 8 closed without qualification,
  8 partial; limits 9-11 unchanged. Nothing deployed, no real
  funds, no mainnet.

## 2026-12-18 — Recovery books observed coins, judgment CPU charged, guard head custody, TWAP price channel

- **Recovery books the observed coins, no claim invented** (gaps 1/7,
  partial): the buffer inside one unsegregated lock is unobservable,
  so the verified observation is booked whole and attributed to
  nobody; claims created 0 where the old inference invented 47
  claimable cents, prior accrual frozen exact as unresolved, haircut
  guesses reversed by name. Releasing a frozen claim and the fund
  sweep remain named. Merged-tree verification: recovery buffer 11/11
  plus ReplayAndWorldTests 2/2, frost CPU budget 10/10 and slot files
  19/19, guard head custody 8/8, TWAP price channel 11/11, loader
  counts bridge 219, frost 644, guard 119, backtest 162; full suites,
  cargo and regtest not rerun whole under CPU contention, claimed as
  nothing more.
- **Judgment CPU charged to the slot, second epoch priced** (gap 3,
  partial): verified-at-ingest memo, two dedup defects fixed (a forged
  copy could decide quorum by order), 2-second allowance inside the
  60, late outcomes refused by name; two worst-case epochs are 109 s
  and do not fit the stress reserve. Hostile-frame lock time, gossip
  and FROST signing CPU stay named.
- **Guard head custody, witness before release** (gap 5, partial):
  cadence is every act; no signature released until the off-store
  witness accepted exactly the next generation, rollback, fork and
  gap refused, witness key rotatable with chained receipts. Guard-set
  rotation still undesigned; real off-disk custody external.
- **TWAP price channel with execution delay** (gap 8, partial): 25
  locked minute months; attested staleness single digits conditional
  on attesting, stress window never attested on a clock hour, delay
  past freshness unhedged exposure dwarfing the TWAP (crash worst
  0.8287 at 1h, 0.5272 at 24h). Liquidity sized as dispersion, still
  no book or volume; no constant moved.
- Code-only queue items 1-8: 0 of 8 closed without qualification,
  8 partial; limits 9-11 unchanged. Nothing deployed, no real
  funds, no mainnet.

## 2026-12-18 — Buffer satoshis decide, parallel fetch, signed guard head, TWAP time stacked

- **The buffer satoshis decide, not the sign of the loss** (gaps
  1/7, partial): four measured mismatches on the canonical vault --
  a quantization loss releasing the buffer to the holder in cents
  while the CET paid the hedge provider and fund, no loss counting
  the fee twice once to the wrong people, the floor spending entry
  cents the fee had eaten, the tail inventing claims on the holder's
  coins. The disposition of every buffer satoshi is now re-derived
  exactly from the verified split (conservation at all 603 outcomes),
  satoshis the authority and cents a floored valuation, a fee paid
  on chain never claimable again, prior accrual against a presigned
  set refused by name; recovery stays the old bounded inference,
  named. Merged-tree verification: buffer satoshis 15/15 with its
  live world, frost slot deadlines 13/13 and budget 6/6, guard
  external head 8/8, TWAP stack 10/10, engine fee sink 14/14 and
  token ledger 35/35, the whole oracle suite 84/84, check_docs
  green; full bridge/frost/engine/funding suites, cargo and regtest
  not rerun whole under CPU contention, claimed as nothing more.
- **Parallel venue fetch, deadlines derived from the slot** (gap 3,
  partial): one bounded join at 11 s a venue while a stress start is
  reachable, two fetches plus agreement plus job build the 60-second
  half exactly against 90 s of sequential timeouts; socket defaults
  derived from the reserve (60, against 431 s before), a handshake
  one total deadline. Venue absence priced and kept at 3-of-3 -- two
  venues would attest one forged venue +1.01% wrong silently. Wide
  area, gossip window, a second epoch and FROST signing CPU stay
  outside every number.
- **Signed external guard head, store file ceiling** (gap 5,
  partial): the consistent rewrite reopened believed with generation,
  head and watermark byte-identical, so the signed head binds the
  whole audited manifest, pin-shard hashes included; opening pinned
  refuses that rewrite, rollback, stale or replayed and forged heads
  by name, exact match, unpinned behaviour unchanged, custody
  external. 262,144 pinned files, refused by count at open and at
  commit. The guard README's stale bare-head advice corrected.
- **TWAP time stacked on execution lag** (gap 8, partial): a declared
  time hypothesis, never a TWAP replay. Every stack without a refusal
  is under one 4h bar, first holder loss 24 to 23 bars, a sampling
  artifact; in continuous hours 90.667h of a 92-hour margin remain,
  refusal add-ons of +8h/+24h another order. The TWAP price channel
  combined with execution delay and liquidity remain unmeasured.
- Code-only queue items 1-8: 0 of 8 closed without qualification,
  8 partial; limits 9-11 unchanged. Nothing deployed, no real
  funds, no mainnet.

## 2026-12-18 — Quantization taken whole, guard pins and backup, roll lag measured, slot budget halves

- **The attested price selects a presigned outcome, or no compelled
  exit** (gaps 2/7, partial): the guarded vault's own selection rule
  imported (exact distance, ties to even, strict tails, u64 domain),
  a compelled exit booking only the selected outcome's transaction
  byte for byte; the continuous waterfall between grid points,
  booked whole before, refused by outcome name. Cost measured and
  booked at the attested price (canonical worst shortfall 496 cents,
  excess 500), recovery bounded and deliberately not quantized, no
  adaptor signature still, and the engine's buffer-cents release
  against the CET's buffer satoshis named as the next slice, not
  absorbed. Merged-tree verification: grid-birth 1/1, presigned set
  2/2, live-redeem FIFO 3/3 plus breaker/failed-set/halt 1/1,
  quantization 14/14, frost slot budget 6/6, guard pins/backup 13/13,
  roll-execution backtest 15/15, check_docs green; full bridge/frost/
  engine/funding suites, cargo and regtest not rerun whole under CPU
  contention, claimed as nothing more.
- **Per-file guard pins, watermark, backup tool** (gap 5, partial):
  every state file pinned by exact bytes in 256 shards the v4
  manifest pins, whole-store audit on open, acts verifying what they
  touch; re-checksummed edits, same-count rollbacks and whole-store
  rollback named; backup under the lock, restore verified whole
  first, only the exact backup where a watermark stands, no force
  flag. Unkeyed pins: a consistently rewritten store still needs a
  head pinned outside the disk.
- **Roll-execution lag and slippage measured** (gap 8, partial):
  declared delays and basis-point hypotheses on the pinned series,
  never a market cost. No holder loss at closes through 23 bars,
  first at 24 in March 2020 ($18.68 on $10,000); one bar marks 22
  entries under the floor inside the bar; deviation and hedge
  slippage exceed the HP's fee share long before they short the
  holder. Liquidity itself and the TWAP-plus-execution sum stay open.
- **Stress slot budget, fetch and Round 0 halves** (gap 3, partial):
  two 60-second halves; sequential fetch permits 90 s of timeouts
  against one of them and 3-of-3 venues makes one absence silence,
  Round 0 about 3.3 CPU seconds a node while the default phase
  deadline can spend the whole reserve on one silent peer. The slot
  closes conditionally, not by construction; parallel fetch,
  stress-aware timeouts and reserve-derived deadlines named; three
  hostile-record defects bounded and regressed.
- Code-only queue items 1-8: 0 of 8 closed without qualification,
  8 partial; limits 9-11 unchanged. Nothing deployed, no real
  funds, no mainnet.

## 2026-12-18 — Whole grid or no birth, agreement socket driver, bounded refusal ledger

- **Grid completeness for the presigned set** (gaps 2/7, partial):
  record v6, v5 refused by name -- the presigned set is the guarded
  vault's whole 603-outcome grid (tail-low, 301 core, 300 upper,
  tail-high; constants parsed from the Rust sources in the tests),
  indices 0..602 exact, every transaction re-derived byte for byte,
  loader and theft registration demanding the same grid. Entry
  price bounded, zero-output CET refused, authorized-txid ceiling
  603. No adaptor signature, outcome selection not wired, continuous
  settlement unchanged until the quantisation decision is taken
  whole or not at all; rolls/refunds outside, no dust rule, the
  368-satoshi floor discontinuity pinned. Integration pass: a
  5,000-digit vout crashed past the refusal handlers; outpoints
  are now bounded to what the chain decoder accepts, with
  regression. Merged-tree verification: guard 90/90, bridge
  grid+presigned 7/7, frost socket 5/5; full bridge/frost suites
  not rerun whole under CPU contention, claimed as nothing more.
- **Window-agreement socket driver and scheduled slot** (gap 3,
  partial): pinned configured channels only, deadlines end the
  slot, one durable result per slot never overwritten,
  `ScheduledNode` running the agreement before its job, per-protocol
  frame cap in the framing. Loopback emulation; the 60-second
  deployment budget still unproven (no fetch, wide area, Round 0, or
  uncontended hardware with a real BIP 340 library in the number).
- **Bounded guard refusal ledger, compaction, manifest pins**
  (gap 5, partial): 8 verbatim per bucket, 256 keys plus overflow,
  exact counts and digest chains, crash-safe audit-first
  `compact()`, v3 manifest counts and act-chain head. Same-count
  rollback between audits and whole-store rollback remain named
  limits; a store made unopenable for good by two vaults claiming
  one bundle in one act, found and fixed.
- Code-only queue items 1-8: 0 of 8 closed without qualification,
  8 partial; limits 9-11 unchanged. Nothing deployed, no real
  funds, no mainnet.

## 2026-12-18 — Unbuffered refused, four crash months, roster rotation, funding builder in regtest

- **Oracle stamp and redeem fee fixed first**: candle closes stamped
  at the close instant (in-progress/future candles dropped), and one
  ceiled redeem-fee formula in engine and unbuffered guard so
  999-cent slicing dodges nothing; named limits stand in the engine
  record.
- **Unbuffered funding refused, exact policy buffer only** (gap 4,
  partial): a shrunken 1,653-sat buffer (25.9% of policy, still 602
  distinct transactions) funded before the gate; zero, shrunken and
  inflated buffers refused by name in builder and independent
  verifier. Unbuffered Rust/guard artifacts remain proofs, not
  funded paths.
- **Four later crash months at the hourly TWAP** (gap 8, partial):
  May 2021, May 2022, June 2022, November 2022, three sources never
  four; floor never attested in 2,235 trigger legs, 21 of 2,928
  hours refused (8-hour blind gap, May 2022), the 15-minute stress
  window never fired in five crash months -- the 20% line is now a
  design question with evidence, not moved.
- **Roster rotation in the emulated bridge** (gaps 6/7, partial):
  verified 1,008-block timelock, quorum-continuity certificate
  pinned at genesis or absent, vaults keep their birth roster, books
  summed across the switch. Who decides a successor and any recovery
  rule below five signing keys remain the author's open decision,
  not adopted; no L2 chosen.
- **Funding builder end to end in regtest** (gaps 1/2/4, partial):
  22/22 checks, funding mined at 264 vB, initial refund spent after
  its locktime; seams kept -- no witness in the builder, guard
  adaptors labelled doubles, no CET settlement or CPFP.
- Code-only queue items 1-8: 0 of 8 closed without qualification;
  limits 9-11 unchanged. Nothing deployed, no real funds, no
  mainnet.

## 2026-12-18 — Buffered guard, engine exits, subset tails in regtest, party signatures

- **Buffered guard policy** (gaps 1/5, partial): `BufferedGuardNode`
  signs or refuses the 2C + buffer form re-deriving it -- buffer as
  policy (300 bps/yr, seven days) inside the signed entry, exactly
  602 distinct transactions at setup (a 20 sats/vB pre-signed fee
  eats the canonical buffer and is refused), whole 21 x 603 bundle
  plus 603 CET bytes, refund clamped only above 8.0x, multi-input
  roll at an attested price with the successor whole against output
  0 and change only to the successor HP. Buffered escrow
  distribution (BULL2 burn evidence undefined), guard-set rotation,
  chain-verified top-up prevouts, sighash/adaptor cryptography in
  the guard, the v3 buffer port and transport remain open.
- **Bridge exits against engine balances** (gaps 6/7, partial,
  rollup-agnostic emulation): funded escrow only from a settlement
  spending the verified lock whole, holder-signed burns with
  permanent nullifiers and floored pro-rata on net cents, forced
  exit reserving its share over 1,008 blocks, one sequence and one
  atomic store, exits tested open under breaker, failed set and
  terminal halt. Live-vault redeem/FIFO, split re-derivation,
  signed transfers, roster rotation, censorship and threshold
  custody remain open; no L2 chosen.
- **Non-designated subset and tails in regtest** (gap 2): subset
  (2, 4, 5, 6, 7), real FROST v3 message, grid 151, tail-low 0.40x
  and tail-high 9.0x clamped to 8.0x confirmed exact by Bitcoin
  Core 32.1.0, 26/26 (4 accepted including the declared live-guard
  control, 11 refused). Trusted-dealer test group, three entries
  not a whole bundle; distributed DKG, announcement provenance and
  the Rust producer remain open.
- **Party (U+HP) CET signatures** (gaps 2/4, partial): plain
  BIP-340 `SIGHASH_DEFAULT`, one pair per distinct transaction
  (602 buffered, 601 unbuffered) over the real BIP-342 sighash,
  Rust-vector locked; 65-byte `NONE`/`SINGLE` sighash types and
  reused nonces refused. The funding envelope field/digest/hook,
  Rust producer, txid-only unbuffered envelope and refund/roll
  signatures remain open.
- All eight code-only gaps remain partial with named remainders;
  limits 9-11 unchanged. Nothing deployed, no real funds, no
  mainnet.

## 2026-12-17 — Buffered bundle verified, TCP Round 0, issuance state machine, intra-bar truth

- **Buffered whole-bundle verifier and funding wiring** (gaps 1/2/4):
  21 x 603 plus the 603 CET transactions byte for byte against the Rust
  form, 602 distinct as an admissibility gate (a pre-signed fee that
  eats the buffer is refused, not funded smaller); the funding builder
  funds 2C + buffer through it or not at all, and the blanket buffer
  refusal is gone. Guard signature cryptography, refund contents and
  Rust/FROST announcement wiring remain open.
- **v3 Round 0 over real loopback TCP** (gap 3): phase deadlines drop
  silent, slow or disconnecting peers without stalling the quorum,
  retry is identical-frame retransmission only, tampered, duplicated,
  truncated, cross-session and v2 bytes are refused on the wire.
  Loopback threads are not a live oracle network; coordinator
  replacement is not built.
- **Issuance state machine** (gap 6): breaker stops mint only with no
  silent timeout, a failed oracle set stops mint and roll until a
  timelocked, audit-noted rotation, an attested tribunal verdict halts
  issuance terminally with exits open. Verdicts, bonds and prices
  remain attestations; mandatory regimes wait on bridge records.
- **Intra-bar extremes measured** (gap 8): OHLC twin of the pinned 4h
  series, every close verified identical. With the trigger checked at
  4h closes the 0.5x floor was never touched in 15,213 possible
  entries (worst 0.5249x, escape one bar wide in 2020-03); keeper-dead
  it was gone through (38 legs, worst 0.4142x) where closes saw
  nothing. A 4h low is not a TWAP attestation; whether the hourly
  four-source TWAP trigger would have fired in time remains open.
- All eight code-only gaps remain partial with named remainders;
  limits 9-11 unchanged. Nothing deployed, no real funds.

## 2026-12-17 — Buffer in the CETs, funding builder, bridge emulation, stake gate

- **Buffered guarded CETs** (gap 1, transaction half): 2C + buffer in
  one joint UTXO, five outputs, 602 distinct transactions against the
  unbuffered 601 (both true, per form), computed multi-input roll,
  438 vB CET / 525 vB roll, regtest 7/7, full Rust suite 106 green at
  integration. Fund custody, guard roll policy, multi-input roll
  rehearsal and cents-versus-satoshis reconciliation remain open.
- **Funding v2 builder** (gap 4): freeze, verify the whole bundle,
  publish, fund — unbuffered form only; the buffer is refused by name
  until the verifier is rebuilt against the buffered bundle. No fake
  wiring.
- **Bridge protocol in emulation** (gap 7): verified L1 inclusion,
  double mint excluded, escrow/burn/forced exit, rollup-agnostic. No
  L2 chosen; not wired to the engine; censorship and threshold
  custody open.
- **Stake-coverage gate in the engine** (gap 6): mint and roll charged
  against disjoint bonded shards under a genesis-declared regime;
  negative-cycle roll bug reproduced and fixed. Regime not yet
  mandatory; pause/rotation open.
- Items 1, 4, 6 and 7 are partial with named remainders, not closed;
  limits 9-11 unchanged. Nothing deployed, no real funds.
## 2026-12-17 — The guard decides for itself (emulation, partial)

- **Live guard policy, executable** (remediation gap 5, partial):
  a guard node with its own key and durable burn-first state signs
  or refuses setup, the whole coverage bundle, sequential daily
  refund slots, a due cooperative roll and pro-rata escrow
  distribution, re-deriving each act instead of trusting the
  request; seven instances, real BIP 340 over re-derived
  statements, five of seven counted, every executed attack refused
  by every honest guard. Policy numbers the specification left
  open are decided with reasons in the module. No transport, no
  real operators, statement signatures are not Taproot sighashes,
  adaptor crypto and buffer outputs remain Rust wiring, and burn
  evidence is observer-signed until wired to the bridge emulation. Nothing
  deployed, no real funds.

## 2026-12-17 — History replayed, coverage decided, v3 on the wire (emulation)

- **Historical backtest** (remediation gap 8, data half): a real 4h
  spot series, 2020-01-01 to 2026-12-17, 15,255 bars, provenance
  enforced by the loader, the existing path engine replayed
  unchanged. Holder loss $0 at closes over 365 legs, worst 7-day
  window 0.5301x, 21 dead days break the floor at closes, 2022
  break-even buffer 211%/yr, unseeded fund 6.61% of mint after
  6.96 years. Availability is the measured failure; intra-bar
  extremes, the median/TWAP price, slippage, real hedge-provider
  behaviour, fee-rate history and snapshot terms remain owed.
- **Combined subset coverage, decided** (gap 2, design half):
  normal 5-of-7 tier only, 21 subsets x 603 outcomes, 601 distinct
  transactions, five guard signatures per point, whole-bundle
  verifier. This decides what the tailed pricing below priced
  without deciding; where the two price the same shape they agree
  exactly, and integration corrected the menu's party signatures
  to 2 x 601 (the tails pay the grid ends). Rust/FROST wiring and
  regtest remain open.
- **v3 transport in local emulation** (gap 3): Round 0 over the
  authenticated channels, no v2 mode, downgrade refused. In-memory,
  one process in the tests, TCP not exercised for those sessions,
  10 bps band policy not measured. Nothing deployed, no real funds.

## 2026-12-17 — The challenge window, the tier at mint, the tailed price

- **Challenge-phase slashing, built** (the tribunal's sharpest named
  gap): a proved theft is lodged against the relay tip it stood on
  and moves no bond; the named judges are frozen while the case
  stands, whatever clocks have been served; anyone relaying a
  heavier honest chain dismisses it with every bond intact, and the
  fork proof cannot be relodged; after the window anyone finalizes,
  finalize itself refusing a provably lost chain wherever the
  4,032-block walk can tell, and the bounty is pulled by the
  presenter, never pushed. Questions after lodging are asked about
  the lodged tip, fresh at lodging, so a late proof near the walk's
  edge still gets its full window. Recommended 18 days, three
  inequalities executable in `tribunal_costs.py` (lodging 19 < 21;
  response 16 < 18 < 21; unbonding 45 > 42), equality and a 7-day
  window refused by test. Price named: victims wait the window, a
  losing fork freezes honest judges for it, 18 days of total relay
  silence still sentences. Contract suite 45/45, Core rehearsal
  30/30 (lodge 578,160 + finalize 490,030 gas against 664,706
  immediate). The escrow and one false price remain outside.
- **The autonomous supply tier, wired to mint** (remediation gap 6,
  tier half): total supply, system accounts included, never passes
  the tier; rolls and exits are never gated. Two holes in the unwired
  machine closed on the way: heights never regress (an adverse event
  at block 0 used to move the clean clock into the past and advance
  a tier at once), and a loss the ledger itself books dirties the
  clock until a heighted record restarts it. Tier gate only — the
  stake-coverage gate can sit far below a tier and this engine does
  not check it. Store format version 4; engine suite 175.
- **The tailed subset price** (remediation gap 2, priced, not
  decided, nothing wired): full coverage of both tiers on the
  603-outcome guarded grid is 28 grids, 16,884 signed outcomes and
  118,188 guard adaptor signatures per vault, fourteen designated
  setups before funding; normal tier alone 21 grids, one-failure
  both tiers 11. A signer outside 1..7 used to "tolerate" failures
  no real grid survives; subsets are validated now. Local prototype
  only, nothing deployed, no real funds.

## 2026-12-17 — The summed-coverage gate: one bond, promised once

- The theft tribunal's first named gap, closed in maintenance and
  reproduced before it was fixed: a bond of 100 consented to two live
  vaults of 80 coverage each — 160 promised on 100 standing — because
  consent checked one vault's floor and never the sum. Now every
  consent charges ceil(coverage / minJudgeSigners) against the bond
  (at least that many judges must sign a theft, so the thieves'
  charges always sum to at least the coverage) and a consent that
  would pass the bond is refused, equal passing and one wei over not.
  Release is never early: a charge stands until the liability end has
  passed, anyone may then clear it, and an adjudicated vault's charge
  ends with the sentence while other live vaults' charges stand. No
  partial withdrawal; topping up grows capacity; no price anywhere.
  Honest bounds: 1x the registered coverage only — the security
  profile's 1.5 margin, disjoint shards and incident halt stay in
  simulation, bonds exactly at the gate leave a second vault the
  first bounty short (24.5 of 25, tested), price drift and the escrow
  remain open, and the reserve still has no exit. Contract suite
  42/42, the Core rehearsal 26/26 again with the gate. Local
  prototype only, nothing deployed, no real funds.

## 2026-12-17 — The theft tribunal: the direct theft, punished by arithmetic

- `BitcoinSPV`, `HeaderRelay` and `TheftTribunal` contracts: headers
  with proof of work and the full retarget, txid and wtxid trees, the
  coinbase witness commitment, raw-transaction parsing, sorted-tree
  non-membership against the authorized set committed before funding
  (603 CET outcomes, 602 distinct txids with the refund), witness-slot
  attribution with a collective fallback, consent per vault, bounty,
  pro-rata compensation, mutual reserve, two unbonding clocks, no
  admin. Contract suite 36/36.
- End to end (`prototype/regtest/rehearse_tribunal.py`, 26/26 PASS):
  bonds locked and vaults registered and consented to before Core had
  ever seen their funding transactions; one vault settled honestly,
  the other stolen by user + provider + five guards, which Core
  accepts; a stranger proved it in one call — signing judges slashed
  in full, silent judges untouched to the wei, bounty and full
  coverage paid, remainder reserved. Honest CET, tampered, below-depth
  and repeated proofs and early withdrawal all refused.
- Design record:
  [prototype/remediation/THEFT_TRIBUNAL.md](prototype/remediation/THEFT_TRIBUNAL.md).
  One bond, on the tribunal chain, so collectible coverage costs more
  (EXAMPLE 24.725%/yr at a 30% adverse-move margin, against 17.308%
  nobody could collect); measured gas, with the standing relay named
  as a fixed cost only scale carries in a dear regime; 144
  confirmations, 45-day unbonding, no challenge phase built and the
  relay kept current as an operational premise. Still outside the
  court: the escrow (no trustless authorized set), one false price,
  silence, censorship. Local prototype only, nothing deployed, no
  real funds.

## 2026-12-17 — Honest-language pass after the audit remediation

- The remediation had already qualified the status, the $1 target,
  and the forced exit (a design requirement and plausible
  conjecture, not a 7-day guarantee). This pass removes the
  absolutes that survived below the status block: "backed 1:1" in
  both READMEs now states its bounds in the same paragraph (DLC
  range, timely attestation, a roll or settlement that lands;
  haircut or no peg settlement outside it, guarded-vault tails
  proved in regtest but not wired, fund custody open); the worked
  example no longer says the vault "never waits until the edge" --
  rolls are a schedule a gap, congestion, or an absent hedge
  provider can defeat; "no admin key" is labelled a specified
  property of an undeployed system in both READMEs and both
  whitepapers; the whitepaper headers say "target", not
  "1 SATD = US$ 1.00" bare; and the Portuguese whitepaper's
  residual-trust sentence is aligned with the corrected English
  one. Company names are out of the prose: the four spot price
  sources are sources A-D in every markdown file (exact public
  endpoints and code identifiers stay in the oracle prototype,
  since code has to call something real), and a testnet faucet
  provider is described generically. Protocol targets named in
  DECISIONS.md stay named, since a decision record without its
  target records nothing. No code, numbers, or claims changed.

## 2026-12-17 — Bonded judges: stake, equivocation slashing, honest limits

- Bitcoin-native judge bond in `satd-vault` (crate 0.3.0): NUMS
  Taproot output, EOTS duty statements with nonce commitments whose
  root sits inside the script, slashing pre-signed by five of the six
  other judges to a fixed compensation script, seven-day minimum
  challenge window, CLTV honest exit, eligibility gate. Bitcoin Core
  regtest accepted slashing completed with the extracted duty key and
  nobody live, and rejected a slash without the duty key, with four
  others, redirected, and withdrawal before the CLTV.
- `prototype/judges`: coalition gain and stake sizing (EXAMPLE $1M
  supply at safety 1.5 needs $600,000 per judge; full bonding 21.0%/yr
  at an EXAMPLE 5% cost of capital, so capital, not gas, decides),
  bonded-custodian wrapped and hybrid-tribunal simulation, measured
  local contract gas against dated observed chain prices.
- Design record:
  [prototype/remediation/BONDED_JUDGES.md](prototype/remediation/BONDED_JUDGES.md).
  Equivocation is permissionlessly slashable; direct escrow theft is
  detectable but not automatically slashable on Bitcoin, one false
  price and silence are not slashable, and the SPV tribunal that
  could slash theft is a labelled conjecture, not built. Custodial
  wrapped bitcoin rejected; a layer 2 only if the token's daily life
  moves there. Not wired into price consensus or mint, not deployed,
  no real funds.

## 2026-12-17 — Post-v1.0 hardening: no settlement outside the DLC range

- `simulate.py::settle()` extrapolated the v0.1 payout formula
  outside `[0.5 * P0, 2.0 * P0]`, contradicting spec invariant I3:
  at $30,000 from a $90,000 entry it paid the HP -0.111111 BTC and
  reported the user whole out of a vault worth $6,667, and at
  $270,000 it paid a CET that was never signed. `settle()`,
  roll-chain legs, and the attested price in `settle_at_attested()`
  now refuse prices outside the range (boundaries inclusive); the
  true spot in the staleness case may still leave it. 3 new tests
  (133 in `tests/test_simulate.py`). Whitepaper §4.4 (both languages)
  states the v0.1 asymmetry and points to the guarded vault, whose
  pre-signed tails are the designed exit -- not this formula.

## 2026-12-17 — Audit remediation: guarded vault, v3 oracle, closed accounting, named gaps

- Two independent audit passes showed the fungible-dollar design did
  not close (cooperative key-path collusion, no secondary-holder
  claim, token not extinguished at settlement, no tails, no price
  consensus, designated signer subsets, open fee circuit). Full
  record, classification, and gap list:
  [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md).
- Guarded vault v2 proved on Bitcoin Core regtest (NUMS key, user +
  HP + >=5 of 7 guard keys, 603 tailed adaptor-pre-signed outcomes,
  holder escrow, decrementing-timelock refunds, authenticated entry
  price; roll 339 vB measured, a floor until buffer outputs are
  wired). `satd-vault` crate 0.2.0.
- Oracle v3: Round 0 price consensus with evidence root in the signed
  bytes, no 4-of-7 tier, fail-closed sources, stress window including
  maturity, 180 s stress freshness; subset coverage costed, transport
  and coverage not wired.
- Engine/simulation: pre-funded BTC stability buffer, free rolls,
  50/30/20 fee split, escrow obligations with pro-rata loss,
  single-cycle BULL2, holder forced-redemption queue, exact integer
  waterfall and step selection everywhere, path simulation with the
  exact trigger (no historical backtest claimed). Engine store format
  3. Documentation checks expanded; suite counts live only in the
  README tables.
- Honest state: not one wired system, not deployed, no token, no real
  funds, no external audit. No release.

## 2026-12-17 — Post-v1.0 hardening: link check covers every doc

- `scripts/check_docs.py` link-checked only the root `*.md` files
  and `prototype/*/README.md` (18 files, 111 relative links): the
  six prototype documents beside the component READMEs
  (`prototype/README.md`, `RUNBOOK.md`, `RUST_DLC_EVALUATION.md`,
  `SIGNET_ENV_SETUP.md`, `WP1_ENVIRONMENT.md`, and
  `prototype/satd-oracle/RUNBOOK.md`) were never checked, so a
  broken link in a runbook would have passed silently. It now
  checks every repository markdown file (24 files, 118 relative
  links, all resolving when this was added), excluding hidden
  directories, `target/`, and `__pycache__/` so tool caches and
  build output do not count. `tests/test_check_docs.py` pins the
  coverage and the exclusions (2 new tests, 8 total). Honest
  limit: existence only -- link anchors (`#fragment`) are still
  stripped, not verified against the target's headings.

## 2026-12-17 — Post-v1.0 hardening: Rust test count enforced

- The previous round left the Rust `prototype/satd-vault` count
  (82 in both READMEs) reported unchecked, since
  `scripts/check_docs.py` counted Python unittest suites only.
  It now also counts `#[test]` attributes under
  `prototype/satd-vault/src/` and hard-fails on a stale claim in
  either README language, exactly like the Python suites; the
  attribute count was verified equal to `cargo test -- --list`
  (82) when this check was added. `tests/test_check_docs.py`
  pins the enforcement (3 new tests, 6 total). Honest limit:
  attribute counting cannot see macro-generated, cfg-gated, or
  doc tests, so it can drift from cargo if the crate ever gains
  those.

## 2026-12-16 — Post-v1.0 hardening: doc test counts enforced

- `scripts/check_docs.py` let the frost test count drift four tests
  behind the suite (both READMEs claimed 428, the loader counted
  432) while still exiting 0: frost was warning-only, the
  Portuguese README table was never parsed, and the Python
  `prototype/cli` / `prototype/satd-oracle` suites were reported
  unchecked. Every Python suite in the component table is now a
  hard check in both languages ("(N tests)" and "(N testes)"), the
  stale frost counts are corrected to 432, and
  `tests/test_check_docs.py` pins the enforcement (3 new tests).
  Honest limit: the Rust `prototype/satd-vault` count remains
  reported unchecked, since this script counts Python unittest
  suites only.

## 2026-12-16 — Post-v1.0 hardening: opt-in pool health check

- The connection pool recorded "no health-check ping on
  checkout" as an honest limit: a stale idle connection was
  handed out and failed fail-closed on the borrower's first
  use. `SocketConnectionPool` now accepts an opt-in
  `health_check_timeout`: when set, `acquire` runs the manual
  heartbeat `ping()` on each idle candidate (outside the pool
  lock, candidate exclusively checked out meanwhile) before
  handout, and a candidate whose ping fails -- or that
  buffers an application message while pinging, which must
  never leak to the next borrower -- is closed and discarded
  while the next idle candidate, or the factory, is tried.
  Factory-fresh connections are not pinged (the handshake
  just proved the peer live); read-only counters track
  health checks run and failed. Honest limits, recorded not
  claimed: caller-driven and opt-in only -- no background
  thread, the peer must be servicing `receive_message()` /
  `ping()` to pong so a busy-but-alive peer can
  false-positive a checkout timeout and lose its healthy
  idle connection, without the opt-in checkout still proves
  no liveness, no automatic reconnection or replacement of
  a checked-out connection, no session resumption or
  replay; still loopback-only, no TLS/Noise -- not
  production transport. 4 new tests (frost suite 432).

## 2026-12-16 — Post-v1.0 hardening: bounded connection pool

- The socket transport recorded "no connection pooling" as an
  honest limit: every use of a peer connection paid a fresh
  handshake, or the caller hand-rolled idle-connection reuse.
  `socket_transport.py` now also offers the opt-in, bounded,
  caller-driven `SocketConnectionPool(max_idle_per_peer=4,
  max_idle_seconds=None)`: idle client `SocketConnection`
  objects are parked keyed by their pinned `peer_id` (at most
  `max_idle_per_peer` per peer, itself bounded by the exported
  `MAX_POOL_IDLE_PER_PEER` cap of 64, with optional idle
  expiry), `acquire(peer_id, factory)` hands out the most
  recently released usable idle connection for that peer or
  calls `factory()` for a fresh one (without the pool lock
  held), and `release(connection)` parks a checked-out
  connection for the next borrower. Checkout is exclusive --
  one connection is never handed to two borrowers, a double
  release or a foreign connection is refused undisturbed, and
  the pool bookkeeping is thread-safe (connections remain not
  thread-safe). A connection that is closed, carries buffered
  heartbeat-era application messages (new read-only
  `SocketConnection.buffered_message_count`), has expired
  idle, or would exceed the per-peer cap is closed and
  discarded instead of pooled or handed out, so buffered
  messages never leak to the next borrower; a `factory`
  result that is not an open `SocketConnection` to the
  requested peer, or carries buffered messages, is likewise
  closed and refused. `close()` closes idle connections,
  refuses further acquires, and closes checked-out
  connections as they are released, without forcibly closing
  them; read-only counters track idle/checked-out and
  created/reused/discarded connections. Parameters and
  `acquire` arguments are strictly validated before anything
  is touched (bools refused). Honest limits, recorded not
  claimed: caller-driven primitive only -- no background
  thread, no health-check ping on checkout (the peer must be
  servicing `receive_message()` / `ping()` to pong, so
  checkout cannot prove liveness; a stale idle connection may
  fail fail-closed on first use, and the caller
  releases/discards it and retries), no automatic
  reconnection or replacement, no session resumption or
  replay; borrowers of one pooled connection share that one
  authenticated session (session keys, sequences, retained
  last frame, and counters carry over), so pool only within
  one trust/application context; still loopback-only, no
  TLS/Noise -- not production transport. 6 new tests (frost
  suite 428).

## 2026-12-16 — Post-v1.0 hardening: bounded reconnect with backoff

- The socket transport recorded "no automatic/background
  reconnection, backoff, or retry loop" as an honest limit: a
  caller whose peer was briefly down had to hand-roll retries
  around `reconnect()`. A closed `connect`-created connection
  now also offers the opt-in, bounded, caller-driven
  `reconnect_with_backoff(max_attempts=5,
  initial_delay_seconds=0.5, max_delay_seconds=30.0,
  backoff_multiplier=2.0)`: it retries that same manual
  `reconnect()` -- each attempt a full fresh dial and fresh
  mutual handshake still pinning the same `peer_id`, so an
  impersonator just fails the pinned handshake on every
  attempt, fail-closed -- sleeping between attempts on a
  deterministic exponential schedule (initial delay,
  multiplied after each failure, capped at the maximum; no
  jitter, first attempt immediate, no sleep after the last).
  Parameters are strictly validated before any socket is
  touched (`max_attempts` a positive integer no larger than
  the exported `MAX_RECONNECT_ATTEMPTS` bound of 100, delays
  finite and non-negative with initial no larger than the
  cap, multiplier finite and at least 1, bools refused), and a
  still-open connection or one with no dial target is refused
  undisturbed, exactly as `reconnect()` refuses. Success
  returns the new connection; exhaustion raises
  `SocketTransportError` chained from the last failure, the
  old object stays closed, and the helper may simply be
  called again. Honest limits, recorded not claimed:
  caller-driven and blocking only -- no background thread, no
  automatic reconnection on a send/receive failure, no
  connection pooling, no session resumption or replay
  (nothing is resent automatically and pre-failure delivery
  stays ambiguous); callers choose the attempt bound and
  delays; still loopback-only, no TLS/Noise -- not production
  transport. 4 new tests (frost suite 422).

## 2026-12-16 — Post-v1.0 hardening: manual application-level heartbeat ping/pong

- The socket transport recorded "no application-level
  heartbeat" as an honest limit: keepalive's kernel probes
  cannot tell a live peer process from a wedged one.
  `SocketConnection.ping()` now sends an authenticated
  heartbeat ping over the established channel (reserved
  plaintext prefix that `send_message` refuses, per-connection
  sequence starting at 1) and waits under one overall deadline
  for the matching pong, returning the elapsed seconds. A peer
  servicing `receive_message()` -- or itself inside `ping()`,
  so simultaneous pings cross and both complete -- answers
  with a pong automatically and keeps waiting; application
  messages arriving during a ping are buffered FIFO for the
  next `receive_message()`, non-matching pongs are consumed
  and ignored, rejected frames count toward the junk-frame
  limits as usual, and a malformed heartbeat is fail-closed.
  Read-only counters (`heartbeat_pings_sent`,
  `heartbeat_pongs_sent`, `heartbeat_pongs_received` --
  matching pongs only) report the traffic; `close()` drops
  the buffer, and a reconnected connection starts with an
  empty buffer, zeroed counters, and sequence 1. Honest
  limits, recorded not claimed: manual primitive only -- no
  automatic or background heartbeat, no liveness guarantee
  (the peer must be in `receive_message()` / `ping()` to
  pong, so a busy-but-alive peer can false-positive a
  timeout, and a failed ping closes the connection; the
  caller picks the timeout); `ping()` must not be used
  mid-adapter-round, where the unfiltered
  `receive_frame()` / `send_frame()` path would reject the
  heartbeat plaintext as malformed protocol; still
  loopback-only, no TLS/Noise -- not production transport.
  4 new tests (frost suite 418).

## 2026-12-16 — Post-v1.0 hardening: manual socket reconnection

- The socket transport recorded "no reconnection" as an honest
  limit: a closed or failed connection could only be recovered
  by the caller re-dialing and re-handshaking by hand.
  `connect()` now remembers the dial target (address, endpoint,
  pinned `peer_id`) and the connection's effective options
  (timeout, junk-frame budget, junk-frame rate limit,
  keepalive), and a closed `connect`-created connection offers
  `reconnect()`: it dials the same address, runs a fresh mutual
  handshake still pinning the same `peer_id` (an impersonator
  answering fails authentication, chained as the cause), and
  returns a new `SocketConnection` with fresh session keys and
  restarted sequences; the old object stays closed, and
  injected deterministic handshake material is never retained
  or reused. `reconnect()` while still open is refused
  undisturbed, and accepted or directly constructed
  connections -- no dial target or pinned peer known -- refuse
  clearly (`can_reconnect` reports which). A failed reconnect
  (peer down, handshake failure) raises `SocketTransportError`,
  leaves no half-open socket, and may simply be retried. No
  replay: the retained last frame, retransmission and
  junk-frame counters, and rate-limit window history do not
  carry over, and nothing is automatically resent. Honest
  limits, recorded not claimed: manual primitive only -- no
  automatic or background reconnection, no backoff or retry
  loop, no connection pooling, no session resumption or
  replay; whether a message sent just before the failure was
  delivered is ambiguous, so at-most-once vs at-least-once is
  the application's problem; still loopback-only, no
  TLS/Noise -- not production transport. 4 new tests (frost
  suite 414).

## 2026-12-16 — Post-v1.0 hardening: opt-in TCP keepalive

- The socket transport recorded "no keepalive" as an honest
  limit: an idle connection to a silently dead peer (crashed
  host, dropped NAT mapping) stayed open indefinitely.
  `socket_transport.py` now offers opt-in TCP keepalive,
  `keepalive`, on `connect`, `listen`/`SocketListener.accept`
  (an accept value of `None` inherits the listener default; an
  explicit value overrides it, including `False` for off), and
  directly constructed `SocketConnection`s. `None`/`False`
  (the default) leaves the socket exactly as the OS created
  it; `True` sets `SO_KEEPALIVE` with OS-default tuning; a
  tuple `(idle_seconds, interval_seconds, probe_count)` of
  positive integers additionally sets `TCP_KEEPIDLE`,
  `TCP_KEEPINTVL`, and `TCP_KEEPCNT`. Values are strictly
  validated before any socket is opened or handshake runs --
  including a platform check: a tuning tuple on a platform
  without the `TCP_*` constants is refused, never silently
  downgraded to `True`. Applying the options is fail-closed:
  a `setsockopt` failure (or a socket without `setsockopt`)
  closes the socket and channel and raises
  `SocketTransportError`, so a partially applied configuration
  is never handed out as a live connection. The effective
  setting is readable as `connection.keepalive` /
  `listener.keepalive`; the listening socket itself is not
  configured. Honest limits, recorded not claimed: opt-in
  only, off by default; kernel probes only, no
  application-level heartbeat (a live kernel with a wedged
  peer process still looks alive); tuning only where the
  platform exposes the `TCP_*` constants; a dead peer is
  detected only after idle + interval x probe_count, at which
  point the next read/write fails closed as usual --
  keepalive neither reconnects nor replays anything; still
  loopback-only, no TLS/Noise or reconnection -- not
  production transport. 3 new tests (frost suite 410).

## 2026-12-16 — Post-v1.0 hardening: manual last-frame retransmission

- The socket transport recorded "no retransmission" as an honest
  limit: `send_message()` discarded the frame bytes, so a frame
  tampered in transit and rejected by the peer could not be
  resent byte for byte by its sender (tests hand-sent via
  `channel.send` + `send_frame` to work around this), and the
  next `send_message` advanced the sequence past the peer's
  expected sequence. `SocketConnection` now retains an immutable
  copy of the last frame successfully handed to the socket via
  `send_frame` (so `send_message` is covered; a locally invalid
  frame leaves the retention untouched, and a socket write
  failure closes the connection as before), and the new
  `resend_last_frame()` writes those exact bytes again -- no
  re-encryption, no channel sequence advance, retention unchanged
  so it can be resent again -- incrementing the read-only
  `last_frame_retransmissions` counter on success; `has_last_frame`
  reports whether a frame is retained, the retained bytes are
  never exposed publicly, and `close()` drops them. Resending
  before anything was sent raises `SocketTransportError` and
  leaves the connection open and undisturbed. Honest limits,
  recorded not claimed: manual, last-frame-only primitive -- no
  ACK/NACK protocol (the sender learns of a rejection only via
  an application-level signal or a missing acknowledgement), no
  automatic retransmission, and no multi-frame buffer (resend
  before sending the next message; resending the last frame
  cannot fill an earlier sequence gap); if the peer already
  accepted the frame, a resend is a replay and the peer rejects
  it undisturbed (sequence check); still loopback-only, no
  TLS/Noise, reconnection, or keepalive -- not production
  transport. 2 new tests (frost suite 407).

## 2026-12-16 — Post-v1.0 hardening: opt-in junk-frame rate limit

- The opt-in junk-frame budget recorded "no time-window rate
  limiting" as its named honest limit: junk interleaved with
  honest frames reset the consecutive streak and never tripped
  it. `socket_transport.py` now also offers an opt-in sliding
  time-window rate limit, `rejected_frame_rate_limit=
  (max_rejected_frames, window_seconds)`, on `connect`,
  `listen`/`SocketListener.accept` (an accept value of `None`
  inherits the listener default, so an explicit unlimited cannot
  override it there), and directly constructed
  `SocketConnection`s. Each rejected frame records a monotonic
  timestamp; when the count inside the sliding window
  `(now - window_seconds, now]` reaches `max_rejected_frames`,
  the socket and channel close and `SocketTransportError` is
  raised, chained from the `FrameRejected` on the
  `receive_message` path. An accepted frame resets the
  consecutive streak but does not clear the window history;
  both limits may be set together and whichever trips first
  closes the connection. Adapter callers on the `receive_frame`
  path report verdicts via `record_frame_rejected` /
  `record_frame_accepted` (the return value stays the
  consecutive streak; the configured limit and in-window count
  are read-only properties), and expired timestamps are pruned
  on every verdict so the stored history stays bounded by the
  limit. Malformed limits (not a pair, non-integer or boolean
  maximum, non-positive/non-finite/boolean window) are refused
  before any socket opens or handshake begins. A private
  `_clock` test seam makes window expiry deterministic without
  sleeping; a backwards clock reading is clamped to the highest
  reading seen, so pruned entries never resurrect. Honest
  limits, recorded not claimed: opt-in only -- the default
  `None` is unlimited and preserves the previous behavior
  exactly; adapter-path frames count only if the caller reports
  verdicts; still loopback-only, no TLS/Noise, retransmission,
  reconnection, or keepalive -- not production transport.
  3 new tests (frost suite 405).

## 2026-12-16 — Post-v1.0 hardening: opt-in junk-frame budget

- The socket transport recorded "no junk-frame rate limiting" as
  an honest limit: a peer could send rejected frames forever and
  the connection stayed open (bounded only by the frame-size cap
  and the read deadline). `socket_transport.py` now offers an
  opt-in budget, `max_consecutive_rejected_frames`, on `connect`,
  `listen`/`SocketListener.accept` (an accept value of `None`
  inherits the listener default), and directly constructed
  `SocketConnection`s. When the consecutive-rejected-frame streak
  reaches the budget, the socket and channel close and
  `SocketTransportError` is raised, chained from the
  `FrameRejected` that exhausted it; an accepted frame resets
  the streak (an attacker without the session keys cannot
  produce one, so the streak counts junk since the last honest
  frame). Adapter callers on the `receive_frame` path report
  verdicts via `record_frame_rejected` / `record_frame_accepted`
  so the same budget applies there. Invalid budgets (non-integer,
  boolean, zero, negative) are refused before any socket opens
  or handshake begins. Honest limits, recorded not claimed:
  opt-in only -- the default `None` is unlimited and preserves
  the previous behavior exactly; consecutive-count only, no
  time-window rate limiting; adapter-path frames count only if
  the caller reports verdicts; still loopback-only, no TLS/Noise,
  retransmission, reconnection, or keepalive -- not production
  transport. 2 new tests (frost suite 402).

## 2026-12-16 — Post-v1.0 hardening: evidence/outcome over TCP sockets

- The DKG socket round recorded the evidence and outcome adapters
  as composing through the same `SocketConnection` framing but
  proven only over the emulated relay. This round closes that
  gap: a full normal 5-of-7 attestation v2 evidence round and a
  full normal 5-of-7 outcome announcement/signing round now run
  over loopback sockets end to end through the documented adapter
  composition (handshake flights via `write_framed`/`read_framed`,
  established channels wrapped in `SocketConnection`, sender
  identity handshake-derived on every frame) -- evidence
  commitments, round-2 request, partials, and result byte-identical
  to the in-process signer and accepted by the unchanged verifier;
  outcome announcement commitments and broadcast, signing
  request, partials, and result with announcement and outcome
  byte-identical to the in-process path and accepted by the
  unchanged verifier. One evidence commitment frame and one
  outcome partial frame cross the byte-flipping proxy and are
  tampered in transit: each is rejected fail-closed with the
  session undisturbed (the outcome signer's step stays burned --
  it signed honestly) and then accepted on honest retransmission
  of the exact frame bytes, without re-signing. Honest limits,
  recorded not claimed: loopback only, still no TLS/Noise,
  retransmission, reconnection, keepalive, or connection
  management -- not production transport. 2 new tests (frost
  suite 400).

## 2026-12-16 — Post-v1.0 hardening: DKG session over TCP sockets

- The socket-transport round drove the signing session over real
  loopback TCP but recorded the DKG adapter (complaint-round
  broadcasts included) as composing through the same framing
  without being driven over sockets in tests. This round closes
  that gap: a full normal 5-of-7 DKG now runs over loopback
  sockets end to end through the documented adapter composition
  (handshake flights via `write_framed`/`read_framed`, established
  channels wrapped in `SocketConnection`) -- all 28 handshakes
  (7 participant-to-coordinator, 21 peer), round 1 broadcasts,
  transcript, share submissions, sender-to-recipient share
  deliveries, a false-complaint/dealer-reveal broadcast pair, and
  all-participant verdict-digest agreement before finalization --
  deriving shares/public parameters identical to the in-process
  DKG and signing BIP340-verifiably. One complaint frame crosses
  the byte-flipping proxy and is tampered in transit: rejected
  with the receiving endpoint undisturbed, then accepted on
  honest retransmission of the exact frame bytes, so the newest
  wire messages are proven over the socket framing, not only the
  emulated relay. Honest limits, recorded not claimed: loopback
  only, still no TLS/Noise, retransmission, reconnection, or
  connection management -- not production transport; and the
  evidence and outcome adapters compose through the same framing
  but remain proven only over the emulated relay. 1 new test
  (frost suite 398).

## 2026-12-16 — Post-v1.0 hardening: DKG verdict-digest agreement

- The complaint-adjudication round below named its next slice:
  broadcast delivery could split views, so participants who never
  saw a complaint could finalize while the complainant could
  not. This round closes that with all-participant verdict-digest
  agreement before finalization, mirroring `reshare_transport.py`.
  The core `dkg.ComplaintSession` now digests the adjudication
  transcript it judged — round 1 commitments, complaints filed,
  pending, and proven not upheld, revealed share values, round
  closed/open, and any cap/abort outcome — canonically, so
  arrival order never matters. A sixth wire message joins the
  strict canonical codec: a verdict-digest broadcast binding the
  session identity, the commitments digest over the round 1 set,
  and that adjudication digest. An honest endpoint produces its
  digest only when every share is in (a valid reveal filling its
  slot), no received share is Feldman-invalid — a bad share is
  complained about, never digested over — and no complaint is
  pending in its view; producing it closes its complaint round
  over exactly the digested transcript. Digests travel
  sender-to-every-peer over the authenticated channels with a
  coordinator copy, never relayed, so attribution stays the
  sender's handshake identity and no verdict is trusted from the
  coordinator (which still cannot decrypt round 2 shares).
  Finalization refuses without burning the endpoint until its own
  digest is produced and a digest from every participant has
  arrived, and aborts fail-closed naming nobody — the disagreeing
  participants listed, not blamed, since selective delivery can
  split honest views — when any received digest differs; an
  equivocating second digest aborts naming its sender.
  Malformed, misbound, unknown-participant, self-, and late
  digests are refused with the session undisturbed, and exact
  retransmissions are idempotent. Honest limits, recorded not
  claimed: agreement proves every participant judged the same
  adjudication transcript, not what any dealer sent privately
  (a valid reveal still proves only that the dealer can produce
  the promised share); a participant withholding its verdict
  digest blocks finalization for everyone, so griefing or
  dropout forces an abort/restart with fresh polynomials; and
  there is still no dropout recovery. 8 new tests (1 core,
  6 transport, 1 authenticated-channel; frost suite 397).

## 2026-12-16 — Post-v1.0 hardening: DKG complaint adjudication over the transport

- The core complaint round below named its next slice: over the
  wire a bad-share report still aborted on the reporter's word,
  because no complaint/reveal broadcast traveled over
  `dkg_transport.py` or the authenticated adapters. This round
  wires it. Two wire messages join the strict canonical codec —
  a complaint broadcast (sender = complainant, payload naming
  the dealer) and a dealer reveal broadcast (sender = dealer,
  payload naming the complainant and publishing the revealed
  share, the one plaintext share in the schema, publishing it
  being the evidence) — each binding the session and a
  commitments digest over the round 1 commitment set it is
  judged against. The coordinator adjudicates its copy through
  its own `dkg.ComplaintSession` as the session record, and
  every participant endpoint adjudicates independently through
  its own session over the accepted transcript, so no verdict is
  trusted from the coordinator (which still cannot decrypt round
  2 shares). A valid reveal exposes the complaint as not upheld
  everywhere it is received and the revealed share replaces
  whatever the complainant privately received — bad share made
  whole, missing share filled, false complaint finalizing
  byte-identical — with finalization rechecking the revealed
  value and refusing while a complaint is pending; a private
  share arriving after the reveal that differs from it is
  equivocation naming the dealer. An invalid, malformed,
  equivocating, or unsolicited reveal, or no reveal before
  `close_complaint_round` or the coordinator deadline, aborts
  naming the dealer; a complaint exceeding a reveal cap
  (threshold−2 per dealer, n−2 per recipient, slots reserved at
  filing) aborts fail-closed naming nobody, so griefing up to
  the cap forces a restart. Malformed, duplicate, self-,
  unknown-participant, misbound, and late broadcasts are refused
  with the session undisturbed, exact retransmissions are
  idempotent, and an honest endpoint refuses to produce an
  unsolicited reveal at all. Over the authenticated channels the
  broadcasts travel sender-to-every-peer on the peer channels
  with a coordinator copy — the coordinator never relays them,
  because a relayed broadcast's claimed complainant/dealer would
  be the coordinator's word instead of the sender's handshake
  identity, and a forged complaint claiming another complainant
  is rejected by that attribution. Honest limits, recorded not
  claimed: a valid reveal proves the dealer can produce the
  promised share and makes the recipient whole, not what it
  originally sent privately, so a dealer that first withheld or
  corrupted a share and then reveals the correct one is
  indistinguishable from a false complainant without signed
  round 2 evidence; a broadcast delivered to only some
  participants can split views (participants who never saw a
  complaint can finalize while the complainant cannot, and a
  dealer never shown the complaint is named by endpoints closing
  without its reveal), so all-participant verdict-digest
  agreement before finalization, as `reshare_transport.py` does,
  is the named next slice; and there is still no dropout
  recovery. 9 new tests (8 transport, 1 authenticated-channel;
  frost suite 389).

## 2026-12-16 — Post-v1.0 hardening: DKG complaint adjudication in the core

- The DKG core (`prototype/frost/dkg.py`) carried a named limit
  since its first round: no complaint/disqualification round, so
  a recipient falsely claiming a bad share could not be
  adjudicated and identifiable abort assumed the reporting
  participant honest. This round closes that gap in the core,
  following the evidence-carrying complaint discipline
  `reshare.py` already uses, adapted to DKG semantics. A
  complaint is a public broadcast naming dealer and complainant
  and carrying no secret; the dealer must answer by publicly
  revealing the share it sent, which anyone Feldman-checks
  against the dealer's round 1 commitments (the complainant
  revealing the value it received was rejected as evidence: it
  could fabricate a bad value and frame an honest dealer). A
  valid reveal proves the complaint not upheld — the false
  complainant is recorded and the recipient finalizes on the
  revealed share, byte-identical public parameters and signing
  included — while an invalid, malformed, equivocating, or
  unsolicited reveal, or no reveal before the complaint round
  closes, aborts the DKG naming the dealer; unlike resharing,
  a faulty DKG dealer cannot be disqualified and excluded,
  because its constant term is already inside the group key.
  Reveals are capped fail-closed, with slots reserved when a
  complaint is filed so pending complaints cannot jointly
  overshoot: at most threshold−2 reveals per dealer (each reveal
  is a public point on the dealer's degree-(t−1) polynomial, and
  t−1 reveals plus any one participant's own share would
  reconstruct its secret contribution; at t≤2 the cap is zero
  and any complaint aborts) and at most n−2 reveals naming one
  recipient (public reveals can never sum to a final share).
  Malformed, duplicate, replayed, self-, and
  unknown-participant complaints and complaints after the round
  closes are refused without disturbing the session, one reveal
  never counts twice, and after an abort every operation
  re-raises naming the faulty party; the complaint session
  validates the round 1 transcript with the same code
  finalization uses, and a participant's reveal/share production
  after finalization refuses cleanly instead of touching the
  burned polynomial. Honest limits, recorded not claimed:
  adjudication is not wired over `dkg_transport.py` or the
  authenticated adapters yet — over the wire a bad-share report
  still aborts on the reporter's word, and carrying
  complaint/reveal broadcasts with transcript-digest agreement
  on verdicts (as `reshare_transport.py` does) is the named
  next slice; and a valid reveal proves the dealer can produce
  the promised share and makes the recipient whole, not what it
  originally sent privately, so a dealer that first withheld a
  share and then reveals it is indistinguishable from a false
  complainant without signed round 2 evidence. 14 new DKG tests
  (frost suite 380).

## 2026-12-16 — Post-v1.0 hardening: filesystem resistance for the oracle attest stores

- The CLI ledger entry below recorded that the oracle attest
  store still did not carry the frost durable stores'
  directory-chain, hard-link, and foreign-ownership
  resistance. This round closes that last named gap
  (`prototype/satd-oracle/attest.py`), so every durable store
  in the portfolio now carries the same floor. The oracle
  component has three durable stores, and all three are
  covered: the oracle key file, the per-vault event state
  (the nonce burn record) with its per-event lock, and
  `samples.jsonl` with its lock. Before this round a
  hard-linked event state kept an un-burned copy of the
  announced nonce record alive past the burn's atomic replace
  (ready to roll back and sign a second outcome under one
  nonce, leaking the oracle secret), a hard-linked or
  symlinked alias carried a different lock name than the
  store it aliased, a squatted foreign-owned lock name in a
  sticky directory would be its owner's to unlink/replace at
  will, and a group/other-writable non-sticky parent or
  ancestor, or one owned by another user, let the whole tree
  be replaced despite the mode-0600 files; `bootstrap` even
  replaced a symlinked samples name instead of refusing it.
  The resistance is reimplemented locally (the oracle
  component stays standalone; it imports neither the engine,
  the CLI, nor the frost package) with refusals in the
  component's existing contract -- a `REFUSE ...` exit naming
  the fix, no new error type -- adapted honestly to this
  structure, where locks are held only across one command's
  load-sign-burn or check-and-write sequence: an existing
  store file is classified and ownership/hard-link-checked
  (`lstat` before opening, `fstat` plus inode comparison on
  the descriptor actually read; symlink and non-regular names
  refuse too, a dangling symlink included) before its lock
  file is created or opened, so a refused alias name leaves
  no lock behind; the parent/ancestor directory chain
  (group/other-writable non-sticky, or owned by neither the
  effective user nor root, refuses; sticky 1777 stays
  allowed) is checked before the lock is created or opened,
  again once the lock is held (the blocking flock wait is a
  window too), and again before every write or rename, and
  keygen/announce check the chain before creating their
  directories in it (directories the tool itself creates are
  made 0700; a pre-existing directory with unsafe posture
  refuses for the operator to tighten by hand instead of
  being silently chmodded, as the event/key directories
  previously were on every run); the lock file is classified
  and ownership-checked via `lstat` before opening and
  hard-link/ownership-checked via `fstat` before any
  `fchmod`/`flock`; loads read only the checked descriptor;
  and writes re-verify the chain, the held lock inode
  (single link, this user, still the inode the lock path
  names), and the store inode (against the inode the load
  checked, where there was a load) inside the lock and again
  before the append/link/rename, so aliasing, replacement, a
  replaced/unlinked lock, or a loosened directory appearing
  mid-command refuses byte-identically with no signature
  released and no temp litter. Existing behavior is
  otherwise preserved: keygen still refuses any existing key
  name, announce still recovers the recorded announcement,
  the burn still records and re-releases the identical
  signature, samples mode is still preserved on bootstrap
  rewrite, and evidence files are still written exclusively.
  One deliberate behavior change: `bootstrap` now refuses a
  symlinked `samples.jsonl` instead of replacing the link
  itself -- the operator removes the alias by hand, then
  re-bootstraps. 13 new tests with real filesystem
  operations (oracle suite 80; the foreign-ownership tests
  skip where chown to another uid is not permitted):
  hard-linked event state refused before the lock is created
  (announce recovery too), hard-linked event lock,
  symlink/dangling-symlink/fifo/directory event names,
  writable non-sticky parent and ancestor refused with the
  store byte-identical and a sticky samples parent allowed,
  foreign-owned event lock/state/key, foreign-owned events
  directory, hard-linked samples and samples lock,
  dangling-symlink/fifo samples names, foreign-owned samples
  lock squat, hard-linked key, mid-burn tampering (hard link
  added, lock replaced, parent loosened -- reached by
  wrapping the temp-file creation the burn itself calls, no
  production test hook) refusing before the rename, the
  event file replaced by a byte-identical copy mid-command
  refusing the burn, mid-bootstrap and mid-append aliasing
  refusing byte-identically, and keygen refusing an unsafe
  directory chain while creating nothing. Honest limits:
  `flock` stays advisory (cooperating processes only;
  same-user direct edit/replacement and NFS/multi-host
  sharing are not excluded); check-then-use races between
  checks remain (caught at the next load/write, not
  retroactively); sticky-directory name confidentiality and
  squatting denial of service on not-yet-created names remain
  (a squatted name that exists refuses, never adopted, but
  only the operator can clear it); a stale hard link/copy
  left behind by an atomic-replace write is still an older
  valid state under another name -- restoring it is
  indistinguishable from restoring a backup, and rollback
  detection still needs a remembered digest/generation or an
  external anchor; and the public `runs/` evidence files are
  written exclusively but are not store-checked (they are
  copies; the burn record is the authority).

## 2026-12-16 — Post-v1.0 hardening: filesystem resistance for the CLI ledger

- The engine store entry below recorded that the CLI ledger
  and oracle attest stores did not yet carry the frost durable
  stores' directory-chain, hard-link, and foreign-ownership
  resistance. This round closes the CLI ledger half
  (`prototype/cli/ledger.py`); the oracle attest store still
  does not carry it (recorded for a later round, not claimed
  here). The CLI ledger had only symlink refusal at the lock
  path: a hard-linked or symlinked alias of the ledger file
  carries a different `<alias>.lock`, so a second writer could
  save concurrently over the same ledger and fork it silently
  at the first atomic-replace write (resurrecting spent vaults
  on one fork); a squatted foreign-owned lock name in a sticky
  directory would be its owner's to unlink/replace at will;
  and a group/other-writable non-sticky parent or ancestor, or
  one owned by another user, let the whole ledger tree be
  replaced despite the mode-0600 files. The ledger now carries
  the same resistance, reimplemented locally (the CLI
  component stays standalone; it imports neither the engine
  nor the frost package) with refusals as `LedgerError`, the
  type CLI callers have always caught, adapted honestly to
  this structure -- the lock is held only across save's
  check-and-replace, not for the object's lifetime, and load
  happens in `__init__` without the lock: an existing ledger
  file is classified and ownership/hard-link-checked on load
  (`lstat` before opening, `fstat` plus inode comparison on
  the descriptor actually read; symlink and non-regular names
  refuse too, a dangling symlink included) and again before
  the lock file is created or opened on save, so a refused
  alias name leaves no `<alias>.lock` behind; the
  parent/ancestor directory chain (group/other-writable
  non-sticky, or owned by neither the effective user nor
  root, refuses; sticky 1777 stays allowed) is checked before
  the lock is created or opened, again once the lock is held
  (the blocking flock wait is a window too), and again before
  the atomic rename; the lock file is classified and
  ownership-checked via `lstat` before opening and
  hard-link/ownership-checked via `fstat` before any
  `fchmod`/`flock`; and save re-checks the held lock inode
  (single link, this user, still the inode the lock path
  names) and the ledger file (the digest is read from the
  checked descriptor; existence/inode re-compared before the
  rename) before the temp write and again before the rename,
  so aliasing appearing mid-save refuses byte-identically
  with the temp file removed. Existing behavior is otherwise
  preserved: mode 0600 for a new ledger (an existing ledger's
  mode still preserved on rewrite), atomic replace with
  fsyncs, lost-update digest detection, and the in-memory
  (`path=None`) mode untouched. 11 new tests with real
  filesystem operations (CLI suite 174; the
  foreign-ownership tests skip where chown to another uid is
  not permitted): hard-linked ledger refused on load and on
  save under both names with no alias lock created,
  hard-linked lock refused with nothing created and again
  after load, symlink/dangling-symlink/fifo/directory ledger
  names refused, writable non-sticky parent/ancestor refused
  with nothing created, a parent made writable after load
  refusing the save, sticky parent allowed, foreign-owned
  directory refused, foreign-owned lock squat and
  foreign-owned ledger/lock refused byte-identical, and
  aliasing appearing mid-save (hard link added, lock replaced
  or unlinked, parent made writable -- reached by wrapping
  the temp-file creation `save()` itself calls, no production
  test hook) refusing before the rename. Honest limits:
  `flock` stays advisory (cooperating processes only;
  same-user direct edit/replacement and NFS/multi-host
  sharing are not excluded); load is a point-in-time check
  without the lock, and check-then-use races between checks
  remain (caught at the next load/save, not retroactively);
  sticky-directory name confidentiality and squatting denial
  of service on not-yet-created names remain (a squatted name
  that exists refuses, never adopted, but only the operator
  can clear it); a stale hard link/copy left behind by an
  atomic-replace write is still an older valid ledger under
  another name -- restoring it is indistinguishable from
  restoring a backup, and rollback detection still needs a
  remembered digest/generation or an external anchor; and the
  oracle attest store still does not carry this resistance.

## 2026-12-16 — Post-v1.0 hardening: filesystem resistance for the engine store

- The frost durable stores (roster state/anchor, outcome burn
  store) carry directory-chain, hard-link, and
  foreign-ownership resistance, but the Phase 2 engine store
  (`prototype/engine/engine_store.py`) -- the durable
  ledger + signed-intent nonce envelope -- had none of it:
  only symlink/non-regular refusal and a parent existence
  check. A hard-linked alias of the state file carries a
  different `<alias>.lock`, so a second opener could run
  concurrently over the same ledger and fork it silently at
  the first atomic-replace write (resurrecting spent balances
  and nonces on one fork); a squatted foreign-owned lock name
  in a sticky directory would be its owner's to unlink/replace
  at will; and a group/other-writable non-sticky parent or
  ancestor, or one owned by another user, let the whole state
  tree be replaced despite the mode-0600 files. The store now
  carries the same resistance, reimplemented locally (the
  engine component stays standalone; it does not import the
  frost package) with refusals as `StoreError`, the type
  store callers have always caught: before the lock file is
  created or opened, the parent/ancestor directory chain
  (group/other-writable non-sticky, or owned by neither the
  effective user nor root, refuses; sticky 1777 stays allowed)
  and any existing state file (hard-linked or foreign-owned
  refuses) are checked; the lock file is classified and
  ownership-checked via `lstat` before opening and
  hard-link/ownership-checked via `fstat` before any
  `fchmod`/`flock`; load re-checks the state file (`lstat`
  before opening, `fstat` plus inode comparison on the opened
  descriptor); and every save re-verifies the directory
  chain, the held lock inode (single link, this user, still
  the inode the lock path names -- an unlinked, hard-linked,
  chowned, or replaced lock refuses), and the state file
  before the temp write and again before the atomic rename,
  so aliasing appearing mid-lifetime refuses the write
  byte-identically and rolls memory back. 10 new tests with
  real filesystem operations (engine suite 160; the
  foreign-ownership tests skip where chown to another uid is
  not permitted): hard-linked state refused under both names
  with no alias lock created, hard link added mid-lifetime
  refusing the save, hard-linked lock refused with nothing
  created and again mid-lifetime, lock replaced or unlinked
  mid-lifetime refusing the save, writable non-sticky
  parent/ancestor refused on create with nothing created, a
  parent made writable after creation refusing the save,
  sticky parent allowed, foreign-owned lock squat and
  foreign-owned state/lock refused byte-identical. Honest
  limits: `flock` stays advisory (cooperating processes only;
  same-user direct edit/replacement and NFS/multi-host
  sharing are not excluded); check-then-use races between
  checks remain; sticky-directory name confidentiality and
  squatting denial of service on not-yet-created names remain
  (a squatted name that exists refuses, never adopted, but
  only the operator can clear it); a stale hard link/copy
  left behind by an atomic-replace write is still an older
  valid ledger under another name -- rollback detection still
  needs a remembered generation, signed state, or an external
  anchor; and the CLI ledger and oracle attest stores do not
  yet carry this resistance (recorded for a later round, not
  claimed here).

## 2026-12-16 — Post-v1.0 hardening: filesystem resistance for the outcome burn store

- The last four hardening rounds gave durable roster
  state/anchor directory-chain, hard-link, and
  foreign-ownership resistance, but the outcome burn store
  (`prototype/frost/outcome_v2.py`) and its `.lock` file had
  none of it: only symlink/non-regular refusal and a parent
  existence check. Burn records are nonce-burn state --
  replacing or rolling back the store can re-sign under
  burned nonces -- so the store now carries the same
  resistance, reusing the shared `owner_lock.py` helpers
  (`check_state_directory`, `refuse_hard_linked`,
  `refuse_foreign_owned`) with refusals wrapped as
  `OutcomeV2Error`, the type burn-store callers have always
  caught. Every lock acquisition -- the one gate every
  attach, load, write, and signing sequence passes through
  -- now checks the parent/ancestor directory chain (a
  group/other-writable non-sticky directory, or one owned
  by neither the effective user nor root, refuses before
  anything is created; sticky 1777 stays allowed) and any
  existing store file (hard-linked or foreign-owned refuses
  before the lock file is created or opened, so an alias
  name carrying a different `.lock` cannot sign
  concurrently over the same burn record); the lock file is
  ownership-checked via `lstat` before opening and
  hard-link/ownership-checked via `fstat` before any
  `fchmod`/`flock` (a world-writable squatted lock name in
  a sticky directory now refuses with `OutcomeV2Error`
  instead of defeating exclusion or raising a raw
  `PermissionError`); and the load/write paths re-check the
  store file (`lstat` before opening, `fstat` on the opened
  descriptor at load, `lstat` before the atomic replace at
  write), so a hard link or foreign owner appearing
  mid-lifetime refuses the next signing sequence
  byte-identically and burns nothing. The temp write file
  is the only other file the module creates (mode 0600,
  single-linked, in the already-checked directory, gone
  before the write returns). 8 new tests with real
  filesystem operations (frost suite 366; the
  foreign-ownership tests skip where chown to another uid
  is not permitted): hard-linked store refused under both
  names, hard-linked lock refused with nothing created and
  again when added after creation, writable non-sticky
  parent/ancestor refused on create with nothing created,
  a parent made writable after creation refusing sign and
  restore, sticky parent allowed, foreign-owned lock squat
  and foreign-owned store/lock refused byte-identical.
  Honest limits: flock stays advisory (cooperating
  processes only; same-user direct edit/replacement of the
  store/lock files and NFS/multi-host sharing are not
  excluded); check-then-use races between checks remain;
  sticky-directory name confidentiality and squatting
  denial of service on not-yet-created names remain (a
  squatted name that exists refuses, never adopted, but
  only the operator can clear it); and a stale hard
  link/copy left behind by an atomic-replace write, like
  any restored older valid store, is still
  indistinguishable from the current burn record from the
  file alone -- rollback detection still needs a remembered
  generation, signed state, or an external anchor.

## 2026-12-16 — Post-v1.0 hardening: durable-file ownership resistance for roster state

- Directory-chain ownership was checked (entry below), but
  the durable files themselves were not: no `st_uid` check
  existed on the state/anchor files, the owner-lock file, or
  the short write-lock files. In a sticky shared directory
  another local user could squat `<state>.owner.lock` (or
  `<state>.lock`) world-writable -- the lock inode would be
  theirs to unlink/replace at will (the sticky bit does not
  bind the file owner), defeating cross-process exclusion,
  or `fchmod` to 0600 would fail with a raw
  `PermissionError` instead of the package's fail-closed
  error; a foreign-owned state/anchor file was caught only
  indirectly, via its mode or an open failure. A shared
  `refuse_foreign_owned` helper in `owner_lock.py` now
  refuses any state/anchor/owner-lock/write-lock file whose
  `st_uid` is not exactly the process's effective user
  (root-owned files are not exempt, unlike directories,
  because `fchmod`/`flock` semantics require owning the lock
  inode; a root process matches root-owned files), checked
  via `lstat` before opening an existing name (a foreign
  file may not even open, under `fs.protected_regular` or
  mode 0600) and via `fstat` on the opened descriptor at
  every touch point: existing-state check before ownership,
  owner-lock acquisition and same-process sharing, every
  write-lock acquisition, and the state/anchor load path.
  Refusals are fail-closed and byte-identical, and
  `endpoint=None` in-memory behavior is unchanged. 4 new
  tests with real filesystem operations (frost suite 358;
  they skip where chown to another uid is not permitted):
  foreign-owned owner-lock squat in a sticky directory
  refused with `OwnerLockError` and nothing created/changed,
  foreign-owned write locks refused on create and on
  re-acquisition, foreign-owned state/anchor refused on
  open/create byte-identical, held owner lock chowned away
  refusing a same-process second open. Honest limits: flock
  stays advisory (cooperating processes only; direct edits
  or lock-file deletion/replacement by the same user and
  NFS/multi-host sharing are not excluded); check-then-use
  races between checks remain, name
  confidentiality/squatting denial of service on
  not-yet-created names in a sticky shared directory remains
  (a squatted name that exists now refuses, never adopted,
  but only the operator can clear it), and a stale hard
  link/copy left behind by an atomic-replace write is still
  indistinguishable from a restored backup -- the monotonic
  anchor / external genesis pin is the defense, as before.

## 2026-12-16 — Post-v1.0 hardening: directory-ownership resistance for durable roster state

- The directory-ownership limit recorded in the entry below
  is closed in code: `check_state_directory` now also
  refuses when the parent or any ancestor directory is owned
  by neither the process's effective user nor root. Mode
  bits do not bind a directory's owner, who can chmod it and
  rename entries in it whatever the mode says -- the sticky
  bit does not bind the directory owner either -- so another
  user's directory anywhere in the chain could have renamed
  the private state tree aside and substituted their own
  under safe-looking modes, defeating the mode-0600 files
  and the owner lock. Root-owned ancestors (`/`, `/home`, a
  sticky `/tmp`) stay allowed because root is trusted either
  way, and a sticky directory owned by this user stays
  allowed. The check runs before ownership is taken and
  again on every write-lock acquisition, refusals leave
  every file byte-identical, and restoring ownership to this
  user restores the legitimate flow. `endpoint=None`
  in-memory behavior is unchanged. 3 new tests with real
  filesystem operations (frost suite 354; they skip where
  chown to another uid is not permitted): other-owned parent
  and other-owned ancestor refused on create for store and
  anchor with nothing created, other-owned sticky directory
  refused on open byte-identical. Honest limits: flock stays
  advisory (cooperating processes only; direct edits or
  lock-file deletion/replacement by the same user and
  NFS/multi-host sharing are not excluded); the ownership
  check trusts root-owned directories and the effective
  user, check-then-use races between checks remain, name
  confidentiality/squatting in a sticky shared directory
  remains, and a stale hard link/copy left behind by an
  atomic-replace write is still indistinguishable from a
  restored backup -- the monotonic anchor / external genesis
  pin is the defense, as before.

## 2026-12-16 — Post-v1.0 hardening: ancestor-directory resistance for durable roster state

- The ancestor limit recorded in the entry below is narrowed
  in code: `check_state_directory` now walks the resolved
  parent path up to the filesystem root and refuses if the
  parent *or any ancestor* directory is writable by group or
  others without the sticky bit. A writable non-sticky
  ancestor would have let another local user rename the
  whole private (0700) state directory aside and substitute
  their own tree, defeating the mode-0600 files and the
  owner lock one level up. A sticky writable directory
  (1777, like `/tmp`) remains allowed at any level -- only
  an entry's owner may unlink/rename it there -- and mode
  0700 for the state directory under user-only-writable
  ancestors remains the recommendation. The check runs
  before ownership is taken and again on every write-lock
  acquisition, refusals leave every file byte-identical, and
  fixing the ancestor mode restores the legitimate flow.
  `endpoint=None` in-memory behavior is unchanged. 3 new
  tests with real filesystem operations (frost suite 351):
  writable non-sticky ancestor (0770/0777) refused on create
  for store and anchor with nothing created, refused on open
  byte-identical, sticky writable ancestor allowed. Honest
  limits: flock stays advisory (cooperating processes only;
  direct edits or lock-file deletion/replacement by the same
  user and NFS/multi-host sharing are not excluded);
  directory ownership is still not compared with the process
  user, check-then-use races between checks remain, name
  confidentiality/squatting in a sticky shared directory
  remains, and a stale hard link/copy left behind by an
  atomic-replace write is still indistinguishable from a
  restored backup -- the monotonic anchor / external genesis
  pin is the defense, as before.

## 2026-12-16 — Post-v1.0 hardening: filesystem aliasing/replacement resistance for durable roster state

- The advisory-lock limits recorded in the entry below are
  narrowed in code. Ownership is keyed by the resolved path,
  so a hard-linked alias of the roster-state store or
  monotonic anchor would have taken a different
  `<state>.owner.lock` and operated the same inode
  concurrently, and a group/other-writable non-sticky parent
  directory would have let another local user unlink and
  replace the mode-0600 state/lock files despite their
  permissions. Now, before ownership is taken (and again on
  every write-lock acquisition and load): a state, anchor,
  owner-lock, or write-lock file with `st_nlink != 1` refuses
  (checked with `fstat` on the opened descriptor, including
  the already-held owner-lock inode on same-process sharing),
  and a parent directory writable by group or others without
  the sticky bit refuses before any state or lock file is
  created. A sticky writable directory (1777, like `/tmp`)
  remains allowed -- only a file's owner may unlink it there
  -- and mode 0700 remains the recommendation; test fixtures
  that relied on umask-created 0770 directories now pin 0700
  explicitly. Refusals leave every file byte-identical, and
  removing the alias or fixing the directory mode restores
  the legitimate flow. `endpoint=None` in-memory behavior is
  unchanged. 9 new tests with real filesystem operations
  (frost suite 348): hard-linked state/anchor refused under
  both names and when linked while open, hard-linked
  owner-lock/write-lock refused with nothing created,
  group/world-writable non-sticky directories refused on
  create and open, sticky writable and private 0700
  directories allowed. Honest limits: flock stays advisory
  (cooperating processes only; direct edits or lock-file
  deletion/replacement by the same user and NFS/multi-host
  sharing are not excluded); only the immediate parent
  directory is checked, not ancestors or directory ownership,
  so the directory tree remains in the trusted computing
  base (including confidentiality of file names in a sticky
  shared directory, where not-yet-created names can also be
  squatted for denial of service); a stale hard link/copy
  left behind when an atomic-replace write moves the state
  path to a new inode is indistinguishable from a restored
  backup -- the monotonic anchor / external genesis pin is
  the defense, as before.

## 2026-12-16 — Post-v1.0 hardening: cross-process durable-state ownership

- The limit recorded in the entry below -- the one-live-adapter
  claim is in-process only, so two processes sharing one
  durable store/anchor files were not excluded -- is now
  closed in code at the durable files themselves. New
  `prototype/frost/owner_lock.py`: opening or creating a
  roster-state store or monotonic anchor takes a non-blocking
  exclusive advisory flock on `<state>.owner.lock` (mode 0600,
  symlink/non-regular lock paths refused, POSIX only -- without
  `fcntl` acquisition refuses rather than running unlocked)
  and holds it for the store/anchor object's lifetime, so a
  second process opening the same files -- to build an
  endpoint, run an adapter, or adopt a rotation -- fails
  closed immediately, before reading or writing anything, with
  the durable files left byte-identical and the holder
  unaffected. Objects for the same file inside one process
  share that process's ownership (reference-counted registry),
  preserving existing in-process behavior including the
  adapter claim; a forked child does not inherit ownership
  and fails closed while the parent holds it. Release:
  `AuthEndpoint.close()` (new; idempotent, refused while an
  adapter claim or a handshake/channel is live, closes the
  attached store/anchor, and a closed endpoint refuses
  handshakes, rotation adoption, chain import, and adapter
  construction), `RosterStateStore.close()` /
  `RosterAnchor.close()` (new; idempotent, durable writes and
  check/observe refuse afterwards, binding a closed store/
  anchor into an endpoint refuses), dropping the last owning
  object, or process exit/crash -- the kernel drops the flock
  with the descriptor, so there is no stale lock to clean up.
  An adapter's `close()` still ends only its in-process claim;
  the endpoint keeps ownership between sessions.
  `endpoint=None` in-memory behavior is unchanged and creates
  no lock files. 12 new tests with real subprocesses (frost
  suite 339): refusal while an adapter is live and between
  sessions across open/create/restore-adapter attempts,
  byte-identical files and holder rotation after refusals,
  release by endpoint close, last same-process close, drop,
  process exit, and SIGKILL crash, fork non-inheritance,
  closed-object refusals, owner-lock symlink refusal. Honest
  limits: flock is advisory -- it binds cooperating processes
  opening the state through this package, not a process that
  edits the files directly, deletes or replaces a lock file
  (the empty `.owner.lock` file must never be unlinked while a
  holder may exist), or shares the files from another host
  over NFS or a similar network filesystem; ownership held by
  a dropped-but-traceback-retained object lasts until the
  traceback is released, so explicit `close()` is the
  deterministic handover; the state directory remains part of
  the trusted computing base.

## 2026-12-16 — Post-v1.0 hardening: one live adapter per endpoint, enforced

- The limit recorded in the entry below -- "one live adapter
  per endpoint at a time is the caller's discipline" -- is now
  enforced in code. Constructing any of the 9 application
  adapters claims its `AuthEndpoint` (weak reference plus a
  claim token on the endpoint; `endpoint.adapter_claim_live`
  reports it), after identity/roster/endpoint-type,
  participant-id, identity-key, roster-digest, and quarantine
  validation, so a refused construction never takes or steals
  a claim, and before evidence/outcome session preparation,
  nonce generation, or burn-store attachment, so a claim
  refusal has no session side effects. A second adapter on the
  same endpoint -- same or different type -- refuses, naming
  the live adapter's type. Every adapter gained an idempotent,
  token-checked `close()` that releases its claim (the reshare
  participant's existing `close()` now also releases it, after
  closing its peer channels); dropping the adapter releases
  the claim the same way once collected, a stale `close()`
  cannot release a successor's claim, and a construction that
  fails after claiming leaks no claim (the partially
  constructed adapter is unreachable, so the weak reference
  clears). `endpoint=None` adapters claim their fresh endpoint
  too, so the rule is uniform. Closing the related gap,
  `apply_roster_rotation` and `import_roster_chain` now refuse
  while an adapter claim is live -- even before the adapter
  starts a handshake, when no handshake/channel check could
  see it -- instead of adopting a rotation under an adapter
  whose session state was derived from the previous roster;
  adoption succeeds after `close()`. 11 new tests (frost suite
  327). Honest limits: the claim is in-process only -- two
  processes sharing one durable store/anchor files are not
  excluded by it, and that cross-process exclusion remains
  deployment work; `close()` ends only the claim, it does not
  close channels (existing channel close semantics unchanged,
  an open channel still refuses rotation adoption), and using
  an adapter after `close()` is caller error; release by
  dropping relies on garbage collection, so on non-CPython
  runtimes the timing (not the fact) of release after drop is
  the collector's.

## 2026-12-16 — Post-v1.0 hardening: adapters run on the durable endpoint

- Every application adapter (`AuthenticatedCoordinator`,
  `AuthenticatedParticipant`, the DKG, evidence, and outcome
  coordinator/participant pairs in
  `prototype/frost/auth_transport.py`, and
  `AuthenticatedReshareParticipant` in
  `prototype/frost/reshare_transport.py`) now accepts an optional
  `endpoint=`: the caller's durable `AuthEndpoint` -- roster-state
  store, monotonic anchor, adopted rotation certificates,
  quarantine state, ephemeral-reuse tracking -- used as that
  object itself (`adapter.endpoint is endpoint`) for one session
  and reused sequentially across sessions, instead of a fresh
  in-memory endpoint per session that could never carry an
  adopted rotation. A supplied endpoint must match the supplied
  identity (participant id and identity key) and pin the same
  roster digest as the supplied roster -- a split roster
  (endpoint rotated, adapter handed the genesis roster, or the
  reverse) refuses instead of silently diverging -- and a
  quarantined endpoint (`roster_recovery_required`) refuses
  adapter construction immediately, before evidence/outcome
  session preparation, nonce generation, or burn-store
  attachment. `endpoint=None` (the default) preserves the
  previous fresh-endpoint behavior exactly; one live adapter per
  endpoint at a time is the caller's discipline, and rotation
  adoption still refuses while an adapter's channels/handshakes
  are live. 16 new tests (frost suite 316), including a full
  normal 5-of-7 signing session on endpoints that adopted a
  signer rotation between sessions, with the retired identity
  refused. Honest limits unchanged: identity provisioning and
  revocation, agreement on which rotation chain is current, and
  rolling back both durable files (or every peer) remain
  deployment/post-v1.0 work.

## 2026-12-16 — Post-v1.0 hardening: monotonic roster anchor and chain recovery

- `prototype/frost/roster_anchor.py`: a durable high-water mark
  in a deliberately separate file from the roster-state store
  (different directory/mount/backup), recording the genesis
  digest it is bound to, the highest epoch observed, and the
  roster and chain digests at that epoch (chain digest defined
  in `roster_rotation.py`: genesis plus every certificate's
  canonical wire bytes in order), in the same strict canonical
  JSON envelope and atomic 0600 temp+fsync+rename+dir-fsync
  discipline as the store. `observe` persists before returning
  success and refuses a lower epoch (`RollbackDetected`) or the
  anchored epoch with different digests (`ForkDetected`);
  same epoch/digests is idempotent; a missing/corrupt/tampered
  anchor fails closed and only explicit creation writes one,
  refusing overwrite. `AuthEndpoint` accepts the anchor
  duck-typed: adoption ordering is persist in the store,
  observe in the anchor, then swap in memory (an anchor failure
  leaves the store ahead and restore heals the stale anchor),
  and restore refuses a rolled-back or forked store before the
  endpoint exists. Recovery is peer chain export/import
  (`export_roster_chain`/`import_roster_chain`): the chain is
  verified from the pinned genesis, must be strictly longer,
  extend the accepted prefix, reach at least the anchored
  epoch, and import only between sessions, all-or-nothing; a
  manually constructed rolled-back endpoint is quarantined
  from handshakes until the import reaches the anchor. 15 new
  tests (frost suite 300). Honest limits: rolling back both
  files consistently, or every peer, remains undetectable (a
  truly external witness is still post-v1.0), the anchor must
  actually be kept separately to help, and endpoints without
  an anchor keep the previous behavior.

## 2026-12-16 — Post-v1.0 hardening: durable roster-rotation state

- `prototype/frost/roster_state.py`: an endpoint that opts in
  persists the pinned genesis roster, the full accepted
  rotation-certificate chain, and the current epoch in one
  strict canonical JSON envelope (exact fields, duplicate
  keys/wrong types refused, checksum, size cap), written with
  the outcome burn store's discipline (temp file in the same
  directory, mode 0600, fsync, atomic rename, directory fsync,
  symlink refusal, advisory lock).
  `AuthEndpoint.apply_roster_rotation` with a store attached
  persists the new certificate atomically before the in-memory
  adoption takes effect -- a persistence failure changes nothing
  and the old roster stays in force -- and restore
  (`restore_endpoint` / `AuthEndpoint.from_roster_store`)
  re-verifies the whole chain from genesis and refuses an
  identity that does not match the current roster pin, so a
  retired key cannot resurrect an endpoint. A missing file
  refuses (only explicit genesis creation writes one, refusing
  to overwrite), tampered/truncated/reordered/genesis-swapped
  files fail closed, and a divergent writer refuses instead of
  overwriting. 12 new tests (frost suite 285). Honest limits:
  rolling the whole file back to an older valid state still
  revives the pre-rotation roster (external monotonic anchor
  remains post-v1.0), the genesis in the file is a trust root
  (pin `expected_genesis_digest` out of band), the identity
  private key is never persisted, and endpoints without a store
  keep the previous in-memory-only behavior.

## 2026-12-16 — Post-v1.0 hardening: roster rotation adopted by live endpoints

- `AuthEndpoint.apply_roster_rotation`
  (`prototype/frost/auth_transport.py`): an endpoint tracks its
  pinned roster and epoch (genesis 0 by default) and adopts a
  rotation certificate only between sessions -- refused while a
  handshake it started or answered is in flight or a channel it
  established is open -- and only if the certificate verifies
  against its current roster at exactly the next epoch
  (gap/replay/forged/foreign refused with no state change). A
  self-rotation requires supplying the successor identity (same
  id, the certificate's new key); rotating another participant
  refuses a supplied identity. After adoption handshakes pin the
  successor roster: the new key is accepted, the old key is
  refused like an impostor's, mixed-epoch peers fail, and a
  second rotation chains. 10 new tests (frost suite 273).
  Adoption is in-memory only, so rolling an endpoint back to
  saved pre-rotation state revives the pre-rotation roster;
  continuity is not legitimacy (a compromised old key rotates to
  the attacker; recovery is an out-of-band re-pin), a lost key
  cannot rotate, there is no revocation or membership change,
  and agreement on the current chain remains deployment work.

## 2026-12-16 — Post-v1.0 hardening: identity-key roster rotation

- `prototype/frost/roster_rotation.py`: a participant hands its id
  to a fresh identity key with a certificate signed by both the
  old pinned key (authorization) and the new key (possession)
  under distinct role tags, binding epoch (genesis 0, +1 per
  certificate), participant id, both keys, predecessor roster
  digest, and the full successor roster (same participant set,
  exactly one key changed, successor digest recomputed); chains
  verify from a pinned genesis roster with a strict canonical
  wire form. 14 new tests (frost suite 263), including the new
  key handshaking under the same id while the old key is refused.
  Rotation proves continuity, not legitimacy: a compromised old
  key rotates to the attacker just as validly, a lost key cannot
  rotate (no revocation/recovery, by design), and agreement on
  which chain is current remains deployment work.

## 2026-12-16 — Post-v1.0 hardening: resharing over authenticated channels

- `prototype/frost/reshare_transport.py`: the resharing core wired
  over the authenticated peer channels -- each participant holds
  only its own old share, contribution frames carry public delta
  commitments plus exactly that recipient's subshare (transcript
  holds commitments only), complaints are broadcast evidence with
  duplicate pairs refused, and derivation requires every
  participant's transcript digest to agree, so an equivocating
  dealer or partial delivery fails closed with the old sharing in
  force. 12 new tests (frost suite 249), deriving byte-identical
  shares/public parameters to the in-process core. Full
  participation is required to derive; old-share deletion remains
  unprovable.

## 2026-12-16 — Post-v1.0 hardening: proactive share resharing

- `prototype/frost/reshare.py`: in-process proactive resharing core
  for the threshold oracle -- same participants, threshold, and group
  key, shares refreshed by zero-constant delta polynomials with
  Feldman-verified subshares, evidence-carrying complaints with a
  reveal cap below threshold-1, qualified-set minimum, and
  epoch/sharing-bound session ids refusing replay. 16 new tests
  (frost suite 237). Transport wiring over the authenticated channels
  is the next slice; old-share deletion remains unprovable.

## 2026-12-16 — v1.0 closed (design + prototypes)

- Owner accepted the smaller-notional Signet leg as satisfying
  Phase 1 exit criterion 1's intent (DECISIONS.md §4); canonical
  $10,000 chain remains regtest-only, a recorded post-v1.0 limit.
- Docs brought to the same reality: README status/counts,
  whitepaper §13 decisions (EN+PT) no longer list decided
  questions as open, docs checker green.
- Post-v1.0 limits unchanged: no audit, no deployment, no token,
  no real funds; mainnet only with a separate express decision.

## 2026-12-15 — Phase 2 prototypes wired end to end (emulated)

- Decisions recorded in `DECISIONS.md`: Citrea as the Phase 2
  rollup target (Alpen Strata fallback), BULL2 as a tradable token
  from Phase 2 deployment (Phase 1 accounting-only), oracle-lag
  rule (15-minute TWAP when the 1-hour move exceeds 20%).
- Phase 1 WP5 live leg completed on Signet at small notional with
  test coins: funding, activation, manual roll, and manual settle
  of the successor vault, both vaults settled (blocks and amounts
  in `PHASE1_PLAN.md`).
- Emulated rollup engine (`prototype/engine`): SATD balances,
  tradable per-vault BULL2 series, fee splitting with stability-fee
  sink distribution to the hedge provider of record, insurance
  fund, haircuts, rolls, circuit breaker, 7-day forced-exit escape,
  Phase 1 vault bridge, durable single-writer persistence, and
  signed user intents with replay protection persisted atomically
  with the ledger.
- Threshold oracle (`prototype/frost`): FROST tiers (5-of-7
  normal, 6-of-7 stress, 4-of-7 fallback), per-tier DKG over an
  authenticated transport/session layer, attestation v2 price
  evidence and per-tier outcome attestation with durable nonce
  burns, each signer holding only its own share.
- Keeper policy prototype (`prototype/keeper`): threshold-tier
  attestation policy, stress-TWAP selection, auto-roll checks.
- `SECURITY.md` and `CONTRIBUTING.md` updated to the prototype
  reality; `OPERATIONS.md` added (operator runbook, incident
  playbooks, pre-mainnet readiness checklist labelled post-v1.0).

## 2026-12-13 — Phase 1 prototype hardening

- Phase 1 prototype landed: Rust DLC vault (CET grid, MuSig2
  aggregation, outcome-bound adaptor points, refund path), single
  oracle attestation service, CLI + local ledger, regtest
  rehearsals of the full roll chain.
- Adversarial-review fixes across the vault lifecycle: whole-grid
  CET pre-signing before funding, funding/activation/settlement
  records re-derived and never trusted, TWAP density and
  attestation gates, malformed-input refusal at every loader and
  verifier boundary.

## 2026-12-09 — Specs and simulation depth

- Phase 1 implementation plan (`PHASE1_PLAN.md`) and DLC/oracle
  interface spec (`DLC_ORACLE_SPEC.md`).
- Simulation coverage of roll-trigger lag, circuit-breaker lag,
  median robustness, and roll cost; test suite past 100 tests.

## 2026-12-08 — Insurance fund analysis

- Gap-crash analysis of the insurance fund and roll-chain
  simulation with tests.

## 2026-12-07 — Initial design

- Whitepaper (English and PT-BR), README, and `simulate.py`
  verifying the payout math.

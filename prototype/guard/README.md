# SATD guard policy — executable service, labelled emulation

Gap 5 of [AUDIT_REMEDIATION_2026-12-17.md](../../AUDIT_REMEDIATION_2026-12-17.md)
was that live guard policy existed as specification only: setup
verification, refund updates, cooperative-roll checks and escrow
burn-evidence checking, with no running guard. This directory is the
guard's half made executable. It is **emulation**: seven guard
instances in one process with deterministic test keys and separate
durable state, no network, no operators, no mainnet, no real funds,
no token. The design it enforces is
[GUARDED_VAULT.md](../remediation/GUARDED_VAULT.md); the bundle it
verifies whole is the [coverage decision](../coverage/DECISION.md).

```bash
python3 prototype/guard/demo_guard.py
python3 -m unittest discover -s prototype/guard/tests -v
```

Pure-Python BIP 340 makes both slow (minutes, not seconds).
Signatures are real, not mocked, and that is the price.

## One form: the unbuffered guard is retired (2026-12-18)

The funding council refused the unbuffered form there
([UNBUFFERED_DECISION.md](../funding/UNBUFFERED_DECISION.md)) partly
because "the guards will not sign" it. At the guard that was not yet
true: `BufferedGuardNode` inherits `guard_policy.GuardNode`, so the
policy guard carried all six unbuffered acts as public methods, and
the honest unbuffered setup (canonical 11,111,111 sats a side, no
buffer field at all) came back signed, the signature verifying under
the pinned guard key — reproduced before the gate. Now every
unbuffered act (`setup_terms`, `setup_bundle`, `refund_update`,
`cooperative_roll`, `escrow_distribution`, and settlement intake) is
refused by name, `unbuffered_form_retired`, at the one signing
chokepoint before the request is read, the refusal burned durably.
That holds on the policy node and the bare base (which now signs
nothing alone), and over a state file that approved an unbuffered
vault before the retirement: no later unbuffered act runs on it, and
the buffered acts refuse it as a form mismatch, so pre-retirement
memory cannot be walked forward or converted. Flipping the legacy
flag on a live instance reopens nothing; it is read off the class.
The acts described next survive only on
`guard_policy.LegacyUnbufferedGuardNode`, the labelled historical
proof the old tests, the seven-guard emulation and the demo run on —
test keys, never wired, constructed nowhere but that emulation, and
nothing it signs funds, mints or settles anywhere. The policy node
is the buffered form below. Honest limit: this is policy
reachability in one Python process, not a sandbox — code that can
define a new class here already holds the secret. The unbuffered
*verifiers* elsewhere (the generic party-signature shape in
coverage, the Rust form and its regtest rehearsals) remain proof
artifacts that sign and fund nothing; funding refuses the form at
its own gate. Evidence: `tests/test_unbuffered_retired.py`, 5 tests.

## What a guard does (the historical unbuffered proof)

`guard_policy.GuardNode` holds one key, the pinned guard set and tier
keys, and durable memory (flock, checksum, atomic rename, fsync —
the evidence-burn discipline). Decisions and refusals are persisted
before a signature is returned; a restart re-signs nothing; an exact
replay is refused rather than re-issued. `now` and `breaker_active`
are the guard's own clock and observation, never request fields.
Every act is re-derived from the guard's own state and the pinned
keys; a vault this guard never approved gets no signature from terms
a request carries in.

1. **Setup terms**, before the guard would adaptor-sign anything:
   terms rebuilt from primitive fields (vault id, collateral,
   maturity), entry price authenticated exact under the pinned v3
   set (`attestation_v3.verify_entry_price`), vault, escrow and HP
   scripts re-derived from the guard set and party keys
   (`taproot_scripts.py`: NUMS key, one vault leaf, escrow guard leaf
   plus CLTV fallback — a declared escrow that is really the pair's
   address is refused), all 603 CET splits and the initial refund
   recomputed with the Rust integer waterfall, fees capped, schedule
   and fallback pinned by policy.
2. **Setup bundle**, before funding: `combined_coverage.verify_bundle`
   over all 21 subsets × 603 outcomes, guard signatures distinct,
   bundle digest bound to this vault and refused if the same content
   was bound to another. Two phases on purpose — terms must be judged
   before the guard's own adaptor signatures exist, the whole bundle
   after everyone's do.
3. **Refund update**: sequential daily slot, never before its due
   time, attested price under the pinned set, exact split clamped to
   the committed 0.5x–8.0x range, decrementing locktime from the
   schedule pinned at setup.
4. **Cooperative roll**: actually due (maturity or the keeper's ±30%
   trigger), attested price inside the committed range, successor
   verified whole (terms, entry price, scripts, bundle) with the same
   mint and P0 equal to the attested price, amounts exactly the
   attested split rolled forward — new vault, HP change to the pinned
   HP script, top-up and fee to the satoshi. The expensive bundle
   check runs last, so a diverting roll is refused cheaply.
5. **Escrow**: settlement first observed against the re-derived
   CET/refund escrow amount (the observer signs, the guard computes),
   then burns paid sats-native pro-rata at the rate fixed at
   settlement, burn evidence single-use durably, distribution refused
   inside the CLTV fallback margin.

`emulation.GuardEmulation` asks the online guards, verifies every
signature under the pinned key, refuses to count divergent
statements, and approves only at five of seven. Proved by the tests
and the demo: honest acts complete, two guards offline still
completes, three offline cannot reach the threshold, and the pair's
shapes — refund one satoshi better for the HP, roll diverting change,
fake burn, inflated P0, self-made oracle, escrow script swap, fee
theft, partial bundle, reused burn after restart, future refund slot
burned today — are refused by every honest guard with a reason.

## The buffered form (2026-12-18)

`buffered_guard.BufferedGuardNode` is the same guard — same key,
durable state, threshold — signing or refusing the wired
`2C + buffer` form of Rust `satd-vault/src/buffered.rs`, through the
verified form in `coverage/buffered_coverage.py` imported, never a
second formula. An act of one form never runs on a vault approved in
the other.

- **Setup:** the buffer is policy, not a request parameter — exactly
  the published 300 bps/yr for the seven-day cycle (6,393 sats on the
  canonical vault). The v3 entry authenticates the price exact and,
  because the v3 message has no buffer field, the Rust buffered `P0`
  signature (own domain, guard-set id, buffer satoshis, fund share)
  under the pinned normal-tier key must name the same window; two
  attestations until the v3 port carries the buffer, named rather
  than faked. Vault, holder escrow, HP-leg escrow and HP fee scripts
  re-derived; the fund script is pinned in the guard and folded into
  its policy set id, because fund custody is open and a
  request-named fund is the pair's address wearing a label. All 603
  CET payouts and Rust buffered outcome messages re-derived, and
  terms that do not settle in exactly 602 distinct transactions are
  refused at setup: an 8,760-sat pre-signed fee (20 sats/vB at 438
  vB, far under the 25 bps cap) eats the canonical buffer and
  collapses the floor into tail-low, so the anchor and CPFP, not a
  fat fee, are the fee-market path.
- **Bundle:** all 21 × 603 entries plus the 603 CET transactions
  byte for byte (five outputs where shares clear dust; shapes 601/1/1
  on the canonical vault), the funding outpoint bound to one vault.
- **Refund:** daily slot, five outputs exact, clamped only above
  8.0x. Below the floor the exact price stands — clamping up to 0.5x
  would pay the holder less and pay the buffer out in a crash.
- **Roll, multi-input:** due, attested to the cent (never a scenario
  constant), successor verified whole at roll time — entry, buffered
  `P0`, scripts, bundle and 603 CET bytes spending output 0 of the
  exact roll transaction re-derived here. Successor `2C2 + buffer2`,
  old HP-leg escrow, HP fee, fund, dust in the change and reported,
  top-ups distinct P2TR above dust, change only to the successor HP
  of record (the pin the Rust builder left to policy), claimed bytes
  equal to the re-derived bytes. Slightly below the floor the buffer
  may still close the roll (the Rust 0.4999x vector, 290-sat dust
  fund share in the change); a short holder settles, above 8.0x the
  clamp CET wins. Proved five of seven over one statement, with the
  theft shapes refused by name: buffer moved to change, one satoshi
  of fund to the HP fee, successor bundle or CETs for another
  funding, missing bundle, unsigned buffer, tampered price,
  scenario-constant successor, underfunding, dust change, repeated
  or self top-up, fat fee.

- **Escrow observation and distribution, both legs (2026-12-18).**
  The pinned chain observer signs, the guard computes: a CET
  observation must name the exact txid the committed CET bytes
  re-derive to, a refund the exact transaction of a slot this guard
  signed at or after its locktime, a roll the exact roll this guard
  signed — the old HP leg of a roll is an escrow too, and observing
  only CETs would strand it. Amounts and outpoints are re-derived;
  the holder obligation in cents is the one issuance-side field
  (bounded by the mint), and the BULL2 denominator needs no observer:
  one unit per cent of notional, series burned whole at settlement,
  so the total is the mint. Burn evidence is defined here for SATD
  and BULL2 alike, rollup-agnostic (no L2 chosen): the pinned burn
  observer signs a domain-separated statement per leg binding form,
  leg, asset, vault, BULL2 series, settlement txid, escrow outpoint
  and script, account, nonce, amount and destination, every field
  but the last four built by the guard from its own state. The
  nullifier is `(account, nonce)`, the bridge's rule, checked across
  every vault and leg in memory — one nonce pays once, anywhere, so
  the issuance side must keep one nonce space per account across
  assets. Payouts are cumulative-entitlement pro-rata: a batch's pool
  is the floored entitlement of all gross burned so far minus what
  was paid, split by largest remainder with ties by nullifier (judged
  against the bridge allocator in the tests), so the last BULL2 batch
  closes the escrow to the satoshi and presentation order buys nobody
  more than a satoshi. Decisions, with the numbers: the holder leg's
  10 bps redeem fee sits **inside the cumulative rational**, not in a
  per-burn cents fee — floored, at 10 bps a 999-cent burn paid a zero
  fee, so the engine's and the unbuffered guard's fee was dodged
  whole in 999-cent pieces until both rounded it up in cents (below);
  this form needs neither rounding, and here a 999-cent burn on
  the canonical CET-300 escrow pays 5,558 sats against 5,563 fee-free, and closing
  leaves the fee itself (5,570 sats on 5,569,479) named in the escrow,
  never distributed by this act because the keeper and oracle pool
  scripts are pinned nowhere yet. A closing residual at or below dust
  folds to the claimants (a $2,000 vault at 8.0x leaves 279 sats;
  refusing dust change would strand the closing batch), while dust
  change on an open leg is refused, never folded out of a later
  holder. BULL2 pays no redeem fee: the engine distributes the whole
  leg and the stability fee already left as its own output. Refused by
  name in the tests: distribution before observation, unpinned
  observers, look-alike txid, one satoshi of amount, unconfirmed,
  obligation past the mint, leg swapped either way, amount or
  destination edited after signing, nonce reused in the batch, the
  other leg, after restart and under a second vault, evidence signed
  for another vault, burns past what remains, dust payout, dust
  change, fee out of the escrow, and anything inside the CLTV margin.
  Signing a refund or roll over a settlement-observed vault is now
  refused too; it was not before this slice.

Still open in this form, exactly: guard-set rotation at the roll,
chain verification of top-up prevouts (claimed here; a real sighash
commits to them), the funding transaction itself (the funding
builder's check), sighash and adaptor cryptography as below, and the
observer seam itself — the bridge front verifies L1 inclusion and
replays an issuance chain in its own emulation, and wiring that
verifier in place of the two pinned observer keys, with the engine's
cents pool (its per-burn ceiling-in-cents fee included, which
agrees with this rational on the rate but not to the satoshi)
reconciled to these satoshis, is named, not claimed. The holder fee residual also waits
on pinned keeper/oracle pool scripts, and a claim whose payout is
dust still cannot relay.

## What the signature proves, and does not

A guard signature here is a real BIP 340 Schnorr signature by the
guard's own key over the digest of the statement the guard
re-derived. It proves that guard judged that exact act under this
policy and set. It is **not** a tapscript sighash signature and
spends nothing: transaction construction and sighash live in Rust
(`sighash_v2`, `sign_plain`), and wiring this policy to them is the
named next step. Bundle verification is structural plus distinctness;
cryptographic `verify_guard_adaptor` over all 63,315 adaptor
signatures is the Rust gate named in the coverage decision, and every
bundle statement says so in its own body.

## Decisions the specification left open

Recorded as internal technical decisions, reversible, with the
alternatives that lost:

- **Refund slots: exactly 7, slot k due at creation + k days,
  sequential.** The specification said "daily" and "finite". Without
  a due time a pair burns every slot on day one at a favourable price
  and the crash update no longer exists; with it, a missed slot can
  be caught up but a future one cannot be pre-signed. Initial refund
  unlocks maturity + 14 days, the last update maturity + 7 days.
- **Refund price clamped to 0.5x–8.0x.** Rust `refund_tx_v2` accepts
  any price; at 16x its split pays the escrow 694,444 sats on the
  canonical vault against the committed tail-high CET's 1,388,888, so
  the HP would prefer the refund to the CET. Guards sign only the
  clamp. Inside the range the exact split may differ from the nearest
  grid CET by the half-step quantization; timelock ordering is the
  design's named protection there, not a second clamp. No `refund`
  attestation type exists in v3, so policy requires the vault-bound
  live `roll_check`.
- **CLTV fallback: maturity + 180 days, distributions stop 7 days
  before it.** "Long" had no number. 180 days is far past any dispute
  or distribution window and still bounds dead-guard loss; the margin
  means a distribution and the fallback to the original user never
  race. A shorter fallback (30 days) bounds loss sooner and strands
  slow holders; that trade is the owner's to revisit with real
  holder behaviour, which nobody has.
- **Fee caps: 25 bps of the vault pre-signed, 100 bps live.** An
  uncapped fee is a theft channel to a colluding miner. 25 bps of the
  canonical 22,222,222-sat vault is 55,555 sats, about 157 sats/vB at
  the measured 352 vB, and the P2A anchor lets anyone CPFP past it;
  live acts have no anchor to lean on. Past the live cap in congestion
  the honest path is the anchored CET, not a blank cheque.
- **Roll amounts, canonical.** "The attested split rolled forward"
  was the whole specification. Same mint, successor P0 equal to the
  attested price; inside the committed range the user leg is exactly
  the new collateral, the HP leg covers its side plus change when the
  price rose and tops up when it fell, the miner fee comes from HP
  excess or top-up and never from successor collateral or a SATD fee
  (rolls are free in the engine), change pays only the pinned HP
  script, dust change is refused rather than folded. Rolls below
  0.5x settle instead; above 8.0x the clamp CET pays holders more
  than a roll would lock. The successor's entry attestation is
  checked with the breaker off only because the roll price already
  passed breaker policy at the same price — the breaker pauses
  minting, never exits.
- **Escrow accounting is sats-native.** The engine books a cents pool
  with socialized loss; the escrow holds satoshis; no document fixes
  the conversion. The rate is fixed at settlement (escrow satoshis
  per cent of obligation), a burn's claim is gross minus the engine's
  10 bps redeem fee under the engine's exact rule — **ceiling in
  cents**, `redeem_fee_cents` — and payout is the floor of claim times
  rate. Floored, the fee was optional: the burn is the holder's to
  slice (gross need only be positive, this form's evidence binds no
  account or nonce to aggregate by, 64 burns a batch and batches
  repeat, a 999-cent payout is nowhere near dust), and on the
  canonical 0.8x escrow 9,990 cents in ten 999-cent burns paid
  138,740 sats against 138,624 whole. The ceiling is superadditive
  and each payout floor shaves again, so the same slicing now pays
  138,610 against 138,611 whole; a fee-free request is refused by
  name, a positive burn pays at least 1 cent with no separate minimum
  (1 cent claims 0, the engine's dust price; 24 cents is dust here,
  25 relays), the overcharge against exact 10 bps is under a cent a
  burn, and multiples of 1,000 cents are unchanged. A short escrow
  haircuts everyone alike, order buys nothing beyond a satoshi of
  rounding (tested both orders), the fee share and rounding stay as a
  named residual this act never distributes, and the miner fee is an
  external keeper input so early redeemers cannot spend later
  holders' collateral on fees. The buffered form stays exact in
  satoshis inside its cumulative rational, so the forms agree on the
  rate, not to the satoshi. Unifying this with the engine cents pool
  is bridge wiring, not a sentence to paper over; pre-existing and
  unchanged by the ceiling, a closing residual at or below dust is
  refused here (`dust_change`), where the buffered form folds it.
- **Settlement and burn evidence are observer-signed.** Pinned test
  keys, 6 confirmations, amounts re-derived by the guard. This is the
  gap 7 seam, labelled everywhere it appears: a real bridge replaces
  the observer signature with an inclusion proof and keeps this
  policy. What is proved here is arithmetic, single-use and refusal
  over evidence, never that a burn happened on any rollup.

## Honest limits

- **No service exists.** One process, instances not machines, no
  transport, discovery, retry, timeout, coordinator replacement or
  state gossip. A guard offline during a roll does not know the
  successor when it returns; catching a guard up from signed
  statements is designed by nobody here yet.
- **No sighash, no adaptor crypto, no funding.** Both shapes are in
  this policy now (the buffered form above, 2026-12-18); unbuffered
  top-ups are amounts, buffered top-ups are claimed outpoints,
  amounts and scripts, and neither is chain-verified here.
- **Scripts not yet pinned against a Rust run.** The leaves follow
  `guarded.rs` and BIP 341, but this round had no Rust toolchain; the
  wiring round must add the byte-for-byte vector before any guard
  signs a real sighash from this derivation.
- **Threshold custody stays threshold custody.** Five guards alone
  can take escrow proceeds; this policy is what honest guards run,
  not a script constraint. Five guards plus the pair can take a
  vault. The CLTV fallback pays the original user, not the holders.
- **Privacy:** guards see every vault's terms, scripts and burns.
  That was the design's declared cost and this service is where it
  is paid.
- **State rollback:** every state file is pinned by the hash of
  its exact bytes in a sharded tree the v4 manifest pins, a
  watermark beside the manifest records the newest commit, and
  opening a guard verifies every pin whole, fail-closed: a flipped
  byte, a re-checksummed edit, a truncation, a swap, a same-count
  rollback of one file, a deletion, a plant, and manifest and
  store rolled back together (while the watermark survives) are
  all named before anything signs; acts verify what they touch, so
  corruption stays contained mid-session.  Pre-pin state upgrades
  trust-on-first-use once, corruption refused rather than pinned.
  `guard_backup.py` backs up exactly the pinned files under the
  lock and restores only what the watermark witnesses exactly, or,
  on a fresh disk, what an externally pinned head or generation
  floor witnesses -- an older backup never resurrects a burned
  decision, and there is no force flag.  The pins themselves are
  unkeyed, and reproducing that limit (2026-12-18) made it worse
  than a bare head: a vault record, its pin shard and the manifest
  rewritten consistently reopened believed with generation,
  act-chain head and watermark byte-identical, so pinning
  `snapshot()["head"]` outside the disk would have believed it too.
  `GuardNode.export_external_head` therefore signs, with the
  guard's own BIP 340 key, a digest of the whole audited manifest
  (guard, generation, head, counts, every pin-shard hash,
  pinned-file count) into a statement meant to live off the disk;
  opening with `external_head=` verifies the signature against the
  pinned set and refuses by name the consistent rewrite, rollback
  behind the pin, a store past a stale or replayed head, and a
  forged, other-guard, truncated or oversized head.  The match is
  exact -- a head cannot prove ancestry, so legitimate acts past
  the exported head refuse until the operator re-exports, and
  dropping the pin is deliberate, never a fallback; no head pinned
  is exactly the unkeyed behaviour, a fresh restore with no signed
  head is still the operator's word, and the backup tool's bare
  `--expect-head` keeps the measured weakness.  Custody and cadence
  closed in code 2026-12-18 (`head_custody.py`), after reproducing
  the residue: five signatures released past a pinned head, the
  disk rolled back whole, the same statement signed again -- no
  export timer fixes that shape, so the cadence is every act.  A
  guard with a `HeadCustodian` attached releases no result,
  signature included, until the off-store witness accepted the
  signed head of the exact manifest that act committed; staleness
  is generations, not seconds, and the witness accepts exactly one
  generation past its last head, refusing rollback, a
  same-generation fork (compaction under custody included) and a
  gap of unwitnessed acts, with the identical head the one
  idempotent replay.  A failed witness withholds the signature and
  the pending head retries before any later act; a crash in that
  window halts the guard at the next open, fail-closed, nothing
  released.  Enrollment is a deliberate named act, never twice.
  The head is still signed by the guard's own key -- rotating that
  key is guard-set rotation, whose pinned-set mechanism now stands
  below -- and the
  witness countersigns chained receipts under a second key,
  refused if it is the guard's, rotatable inside the mechanism
  (retiring key signs the successor at the last witnessed sequence,
  successor proves possession, epochs sequential and bounded at
  64, receipts verifiable standalone from the genesis key).
  External, named: the custodian really running off the guard's
  disk under another operator (here one process, labelled test
  keys, secrets in memory only), the operator's enrollment word
  and recovery of a halted guard, and a rollback of the custody
  file itself between processes -- in-session it is caught by
  digest, across a restart it is the custody failure the second
  disk exists to prevent.  The
  store also has a declared ceiling, `MAX_STORE_FILES` = 262,144
  pinned files (256 shards x 1,024), refused by count at open and
  at commit; inside it the open audit stays linear by design.  Refusals are a bounded ledger, not a
  file per act, and `compact()` absorbs legacy segments through
  the journal while auditing, never rewriting, decisions, vaults
  and markers (`SPEED.md`).
- **Guard-set rotation is a mechanism, never a succession
  decision** (`guard_set_rotation.py`, 2026-12-18).  Who chooses a
  successor is the author's open decision and no code here chooses
  one: the mechanism starts where a successor set already stands
  authorized, meaning at least 5 of the 7 current guards signed the
  certificate installing it -- so one lost guard can be replaced by
  five of the other six, and below quorum rotation is refused by
  name, recovery from there staying the author's decision rather
  than becoming a flag.  Epochs are sequential from a pinned
  genesis, each certificate names the digest of the set it retires,
  the whole successor set, and a boundary generation per changed
  guard (the retiring key's last head; the successor's first is
  boundary + 1, every generation exactly one owner); changed keys
  prove possession and must be fresh, never in any earlier set at
  any seat, so rollback to an old set, a recycled key and a seat
  swap are refused by construction, and replay or fork meets a set
  it does not name.  The witness makes the line real: a custodian
  created with the genesis set pinned applies a certificate only
  when its guard's boundary equals the last generation witnessed,
  exactly, countersigns the rotation receipt into the same digest
  chain as the head receipts, and verifies heads under the
  successor only from then on -- the successor cannot sign before
  the line, a retiring process that can see the witness move is
  refused before it commits, and one that cannot gets no head
  witnessed, releases no signature and halts the guard fail-closed.
  Reproduced before the slice, a successor over the identical store
  signed the identical act and body a second time, the statement
  digest having moved with the policy set id; the node now bridges
  its decision memory over every earlier witnessed set (the buffered
  form with that epoch's Rust set id too) and refuses the replay by
  name, bodies carrying set-dependent bytes honestly excepted.
  Named limits: existing vault scripts pin the old 5-of-7 on chain,
  so rotating service keys moves no coins and cannot stop an old
  key signing what an old script allows -- vault migration is the
  mechanism below, in emulation, and rotating
  while old vaults live keeps the old keys necessary; five colluding
  current guards can rotate to their own set, which is the threshold
  itself; a changed guard must be quiesced at its boundary; seven
  custodians apply a certificate separately, so mixed epochs are
  possible and visible by policy set id, never countable together;
  uncustodied guards get none of this, no witness being able to prove
  their boundary.  At most 32 epochs, counts refused before
  cryptography (`SPEED.md`).
- **Vault migration at a rotation: vaults drain, escrows are
  swept** (`vault_migration.py`, 2026-12-18, labelled emulation).
  The scripts decide the shape: the vault leaf is five guards *and*
  both parties, so no quorum moves a live vault alone, and an early
  same-terms re-lock would spend the outpoint 603 pre-signed CETs
  stand on to shorten a tail of at most fourteen days -- council
  decision, no early re-lock.  At the natural roll (maturity to the
  refund era) the successor vault and the old HP-leg escrow are born
  under the current set, signed by five old guards and both parties;
  a vault whose parties will not roll settles through pre-signed
  bytes into honestly old-set escrows, the one place the overlap
  grows.  Escrows, the 180-day tail, are swept by five old guards
  outside the fallback margin, satoshis preserved exactly (the fee
  is a declared top-up, never shaved off holders) and the original
  fallback clock never reset; distribution and the party's CLTV
  claim are the other exits.  An old epoch's inventory is signed by
  five of its own guards -- any five attesters overlap any vault's
  five setup signers in at least three seats, and the same five
  prove the old quorum alive when the overlap opened, load-bearing
  when a rotation changed more than two seats and the unchanged
  seats alone are below threshold.  Below quorum every act is
  refused by name, no flag: recovery there is the author's open
  decision, as is who chooses a successor.  Scripts re-derived per
  epoch, outpoints created once ever, chained receipts, satoshis
  conserved per event and in total, births under the current set
  only, retirement signed by five current guards and refused while
  one old coin lives or the inventory was never attested.  Every
  drain order of a small fleet enumerated against the receipts
  alone.  Named seams: policy statements, not tapscript sighashes
  or transaction bytes; roll amounts conserved and capped here,
  re-derived from an attested price by the buffered guard, whose
  bundle verification is still unwired (the decision-memory half is
  the next bullet);
  trigger rolls before maturity not claimed; settlement is the
  pinned observer's attestation; births and top-ups recorded, not
  proved funded; a coin nobody broadcasts or claims keeps its
  epoch unretired, honestly.
- **Migration inside custodied decision memory**
  (`custodied_migration.py`, 2026-12-18, labelled emulation).  The
  successor guard burns each quorum-signed act -- attested inventory,
  roll, settlement, escrow sweep, distribution, fallback claim,
  retirement at zero -- as one immutable decision slot on the
  witnessed chain head, released only once the off-store witness
  accepts the store head, and signs none of the act itself: its
  service key signs the head, the old keys sign migration statements
  in their own domain elsewhere, so the retiring key's service
  boundary is never bent around migration and a rotated-out process
  records nothing, not even a refusal.  The chain is the witness's,
  never the caller's; uncustodied, unenrolled and unrotated nodes
  are refused by name.  Validation and cryptography run off the
  store lock, the slot and content marker are re-checked under it, a
  stale process meets its slot taken and halts, refusals are burned
  into the bounded ledger without burning a slot, and a restart
  re-proves every act from the pin-audited store -- gap, reordering,
  disk edit and replay each refused whole.  Unsigned births are
  deliberately not burned.  Evidence:
  `tests/test_custodied_migration.py`, 6 tests; numbers in `SPEED.md`.
- **Buffered successor bundle and exact migration bytes**
  (`buffered_migration.py`, 2026-12-18, labelled emulation).  The
  bundle, amounts and bytes residue the custodied slice named,
  closed; sighashes and witnesses followed below, regtest has not
  (a node is present, `~/.local/bin/bitcoind`; an earlier check
  looked only on `PATH`).  A current-set buffered guard verifies the
  successor whole through its own acts -- setup under the current
  guards, then last the 21 x 603 bundle and 603 CET bytes spending
  output 0 of the exact roll -- at the attested price to the cent.
  The old terms are bound to the inventoried coin, not trusted and
  not requiring a local record: the vault id re-derives from
  parties, P0, mint and creation, and id, parties, maturity, old
  script and `2C + policy buffer` are what five old guards signed,
  so an unbuffered coin cannot migrate as buffered.  The old HP leg
  is born under the current set on the old fallback clock, HP fee
  and fund are named exits never relabelled change, and the ledger's
  two exact-bytes acts (`roll_vault_buffered`, `migrate_escrow_tx`)
  re-derive every script and share and re-parse the non-witness
  transaction with the funding verifier's strict parser -- capped
  at 4,096 bytes before parsing, canonical varints, no trailing
  bytes, inputs and outputs in order to the satoshi, created coins
  naming the txid the bytes hash to.  Burned through custodied
  memory, a restart re-proves quorum, clocks, conservation and
  bytes; the bundle entries are not stored (digests are, as in the
  guard store), so restart does not re-verify 12,663 entries it
  does not hold, and says so.  Still residues, by name: the regtest
  rehearsal, cryptographic
  adaptor verification, trigger rolls and a different hedge
  provider, settlement bytes past the observer seam, carrying a
  half-drained overlap across a second rotation, and coordinating
  seven custodians (one guard's memory is evidence it saw a quorum,
  not that coins moved).  Below quorum and who chooses a successor
  stay the author's open decisions.  Evidence:
  `tests/test_buffered_migration.py`, 2 tests; numbers in `SPEED.md`.
- **Migration sighashes and witnesses** (`migration_sighash.py`,
  2026-12-18, labelled emulation).  The exact bytes hid an unsigned
  input: a migration is the old coin plus declared P2TR top-ups, so
  five old guards and both parties never made a spendable
  transaction, and the default sighash commits to every prevout, so
  a top-up mis-stated by one satoshi would have killed the guards'
  signatures on chain while every policy check passed.  Now one
  BIP-342 tapscript sighash for the coin (the Rust-vector-locked
  `coverage/guard_crypto` one, imported) and one BIP-341 key-path
  sighash per top-up (new code, pinned to the BIP-341 wallet test
  vectors' nine-input `SIGHASH_DEFAULT` case, published sighash and
  witness both; control blocks pinned to the same vectors).  Leaf
  and control block re-derived per epoch and judged by the BIP-341
  rules against the inventoried script; a witness is assembled or
  accepted only when every input verifies -- guards in their seats,
  absent empty, both parties for a vault, the top-up owner over the
  declared amount -- and the tracker's parser reads the bytes back.
  The 307-byte roll witnesses to 1,179 bytes, 525 vbytes, so its
  1,000-sat fee is 1.9 sat/vbyte: a number now, where the ledger's
  basis-point cap never judged size.  Still residues, by name: no
  guard act produces these signatures yet (custodied memory burns
  policy statements; sighash signing under decision memory is the
  coordination round), script-path top-ups, chain-verified
  prevouts, script execution, sigop budget and relay -- the regtest
  round, on a node that is present.  Evidence:
  `tests/test_migration_sighash.py`, 8 tests; numbers in `SPEED.md`.
- **Breaker and clock are inputs.** Deriving the breaker from the
  hour-over-hour TWAP is keeper work this emulation does not run.
- Pure-Python crypto, not constant-time, not audited. No keeper or
  oracle set runs; the keeper-side request builders in
  `emulation.py` are fixtures, not a keeper service.

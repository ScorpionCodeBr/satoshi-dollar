# Response speed: guard and keeper, measured 2026-12-18

Response speed is quality, always checked (the author's standing
rule).  This pass measured the main paths of `prototype/guard/` and
`prototype/keeper/` and the hostile cost wherever third-party data
enters, fixed the real defects with declared ceilings checked
*before* the work they bound, and locked each one with a regression
that crashed or ran unbounded before and refuses by name after
(`tests/test_speed_ceilings.py` in both directories).  No test,
assertion or verification was cut for speed; honest inputs and
plausible attacks keep their exact earlier results and reasons,
which the new tests pin beside the hostile cases.

Times are wall clock on a shared 1.5-CPU machine, so read them as
orders of magnitude, not benchmarks.  Before/after, same inputs:

| Hostile input | Before | After |
| --- | --- | --- |
| Guard request, 300,000 fields | 66–275 ms and a **3,188,928-byte refusal detail**, burned into durable state, so one request bloated every later act | 0.06 ms, detail under 200 bytes |
| Guard request, mixed-type keys | `TypeError` crash from `sorted()` | named `malformed_request` |
| 10 MB hex string for a 33-byte key | ~29 ms (decoded and re-encoded before its size was judged) | 0.03 ms |
| Fee `10**5000` | `ValueError` crash formatting the refusal (4,300-digit limit) | named refusal, 128-bit magnitude ceiling |
| Bundle, 200,000 distinct entries | ~1,687 ms of verification before the set comparison refused it | 0.04 ms (counted against 21 × 603) |
| Guard state file, 80 MB | ~832 ms read whole and parsed, on every act | 0.3 ms refusal (`MAX_STATE_BYTES` = 16,000,000, size checked before reading) |
| Guard state, 100,000-deep JSON | `RecursionError` escaped as a crash | named unreadable-state `GuardError` |
| Keeper attestation, 300,000 fields (v2 / v3) | ~678 / ~730 ms, every caller name sorted and formatted into the verdict | 0.07 / 0.02 ms, count only |
| Keeper v3, 300,000 sources | ~713 ms | 0.10 ms (cap 16, four times the known set) |
| Keeper v3, list as attestation type | `TypeError: unhashable` crash | named `unknown_attestation_type` |
| Keeper `now = 10**5000` | `ValueError` crash formatting the age | `malformed_now` |

The buffered CET list is likewise counted against the 603-outcome
grid before any transaction is parsed.  Caller names and values are
never formatted back into a refusal detail or verdict in these
paths; counts are.  The fallback tier keeps its named refusal at
any attestation size (one dict lookup, checked first), and
duplicates/unknowns at plausible sizes keep their original reasons.

Main paths, honest inputs (per call, shared machine): keeper v3
validation ~0.04–0.07 ms, stress-TWAP selection ~0.003–0.026 ms,
next roll check ~0.002 ms, guard `derive_terms` ~0.03 ms, empty
guard state snapshot ~0.07–0.66 ms.  The expensive honest acts are
expensive by design and were not thinned: setup re-derives all 603
CET splits, bundle verification walks 12,663 entries, and BIP 340
is pure Python.  There is no regular expression anywhere in either
module, so no ReDoS surface; burns (64), top-ups (16) and hex
identifiers were already capped, and list equality against a
re-derived split compares lengths first.

Honest limits, named rather than called fast:

- Guard state was one JSON file loaded and rewritten whole on
  every act, and a guard driven to the 16 MB ceiling stopped
  signing.  Closed 2026-12-18 (below): per-vault storage, then the bounded
  refusal ledger and compaction.
- One CET's raw bytes inside the 603 are parsed by the coverage
  verifier, outside this module; their size ceiling belongs there.
- `now` on the guard is the node's own clock by design, never a
  request field, so it carries no caller ceiling.
- Integers past 128 bits are refused as malformed.  Every sat,
  cent, timestamp and index in the design fits far inside that;
  a value past it was never a bigger amount, only caller-priced
  arithmetic.

## Per-vault guard store, 2026-12-18

The state path is a small manifest; `<name>.store/` beside it holds
one checksummed file per vault, per burned decision, per refusal
segment, and per global index marker (bundle content, funding
outpoint, burn nullifier -- the three questions an act used to
answer by scanning every vault).  File names are hashes of ids, a
write-ahead journal fsynced before any file moves keeps the act
atomic (re-applied idempotently on open; the signature still comes
only after the commit), and the 16 MB ceiling now binds each file,
checked before the read and before the journal.  A v1 single file
migrates whole or not at all, generation preserved; a store beside
a v1 it did not migrate is a named refusal, v1 intact.  State is
manifest plus store together: the manifest alone is refused, so a
backup that copies one file fails loudly instead of signing from
amnesia.  Equivalence is a corpus run against an independent
single-file reference with the retired scans -- same decisions,
refusals and final memory, act by act
(`tests/test_per_vault_store.py`), beside the whole guard suite.

Measured interleaved, same session, shared machine, median of 9,
records of ~2.8 KB; an act loads its vault, mutates it and burns a
decision, a lookup answers the bundle-content question:

| Vaults | Act, one file | Act, per-vault | Lookup, scan | Lookup, marker |
| --- | --- | --- | --- | --- |
| 1 | 79.5 ms | 282 ms | 0.62 ms | 0.99 ms |
| 100 | 101 ms | 254 ms | 10.5 ms | 0.97 ms |
| 1000 | 473 ms | 275 ms | 209 ms | 0.86 ms |

Read it honestly: the per-vault act is flat in the number of vaults
and the lookup is ~240x faster at 1000, but at small counts the act
is slower than one file -- atomicity across files is several
fsyncs (journal, vault, decision, manifest, directories) where one
file needed two, and this disk prices an fsync near 25 ms under
load.  Real signing acts re-derive CET grids and BIP 340 in pure
Python far above either number; what the store buys is that state
never again prices an act by every other vault, refusal volume
cannot stop signing, and no ceiling is shared.  Hostile, at 1000
vaults: a 100,000-deep vault file refuses by name in ~11 ms, an
oversized one in ~0.7 ms (size before read), and the vault beside
the corrupt one reads in ~1.8 ms -- corruption contained, where
one file refused everything.  A list as a vault id crashed the old
dict with `TypeError`; it is now simply unknown.

Limits then named, since narrowed below: deletion or rollback of
a whole file; no compaction or refusal ceiling.  Still standing:
one vault's own record grows with its own burns (nullifiers live in
the record and as markers, and a changed vault re-checks its
markers) under the per-file ceiling; `snapshot()` reads everything,
by name, and no act calls it; no backup tool -- copying state means
manifest and store together, under the lock or stopped.

## Bounded refusal ledger, compaction, manifest pins, 2026-12-18

Confirmed in the code before building: refusals were one segment
file per refusing act with no ceiling; there was no compaction; and
there is nothing else to compact -- no superseded decision exists
(one file per digest, restatement refused), vaults are overwritten,
the journal is deleted per act.  Decisions, vaults and markers are
replay and claims, forever, so compaction audits them and touches
none.  A real defect fell out: two vaults changed in one act
claiming one bundle passed the disk check (neither marker existed),
reached the journal, and refused in apply -- a journal every later
open re-refused, the store unopenable for good, reproduced before
the fix.  Claims are now judged against each other before the
journal, like every other conflict.

A refusal is audit, not security state (no act reads one back to
decide), so it gets declared ceilings instead of forever: one
ledger file, per (act, reason) bucket the exact count, first/last
time, a digest chain over every refusal of the bucket, and the
first four and last four verbatim; 256 keys, then one overflow
bucket; detail past 512 chars stored as prefix, length and sha256;
malformed shapes bounded, never crashes.  A flood of one reason
evicts no other reason's evidence and no decision or claim, and
the ledger is read only by an act that refused, so a corrupt ledger
stops bookkeeping by name, never signing.  There is still no
time-based rate limit, by decision: each act costs its caller the
same fsyncs, volume no longer grows the store, and lock contention
is the transport's to price.

`compact()` absorbs legacy segments (the ledger names the last
generation absorbed; a crash after the ledger write or inside the
deletions leaves segments already named, ignored and removed next
time, never counted twice -- a segment past that name is a named
refusal) and crash temporaries, under the lock, logical state
identical, proved against an oracle recomputed from the original
refusal list with the security files byte-identical.  The v3
manifest pins vault/decision/marker counts and a digest chain over
acts (`head`, in every snapshot for an operator to pin elsewhere);
v2 stores and v2 journals upgrade trust-on-first-use, named, since
nothing earlier pinned their counts.  Audit names deletion,
planting, a rolled-back manifest, and a record rolled back past
its markers.  Not closed, with the why: a same-count rollback of
one file between audits needs per-file pins, which price every act
by the whole store or need a sharded tree of their own -- a named
slice, not a detail to smuggle in -- and manifest-plus-store
rollback needs the external witness.  No backup tool, unchanged.

Measured, shared 1.5-CPU machine under heavy parallel load (load
average 7-11 during the after runs, so wall times are orders of
magnitude; bytes and files are exact).  Real disk, 300 same-reason
refusals: before +102,215 bytes and +300 files at both 100 and
1,000 vaults (340 bytes and one inode per refusal, forever); after
+571 bytes and +0 files, the ledger then stable.  tmpfs, 1,000
vaults, 2,000 refusals: before 4,032 files / 3,696,293 bytes and a
~2,200 ms snapshot holding 2,024 verbatim refusals; after 2,018
files / 3,048,429 bytes, snapshot ~630-690 ms, 8 verbatim and the
exact account.  Honest trade: a refusing act now reads and rewrites
the small ledger (tmpfs median ~3-4 ms after a flood against
~0.8 ms for appending a segment nobody read; on real disk both are
fsync-priced, 55-200 ms with load), and at the synthetic worst
ledger (256 keys x 8 x 400-char details, 976,318 bytes -- more keys
and longer details than the policy can reach) a refusing act took
~310-480 ms under that load while a signing act beside it took
~1.4-1.9 ms: bounded, and signing never pays it.  Lookup stayed
~0.3-0.7 ms at 1,000 vaults; signing acts flat in vaults and in
refusal volume.  Compacting 5,000 legacy segments: ~3.4-5.3 s under
load, 1,280,849 to 4,267 bytes, total and chains exact.

## Per-file pins, watermark, backup tool, 2026-12-18

The slice the section above named, closed: every state file
(vault, decision, marker, refusal ledger or legacy segment,
migration marker) is pinned by the sha256 of its exact bytes in
one of 256 pin shards, the v4 manifest pins each shard, and a
watermark beside the manifest records the newest (generation,
head) ever committed, advanced inside every commit.  Reproduced
before the fix: the per-file checksum is unkeyed, so a record
edited and re-checksummed by whoever held the disk was believed on
the next open (counter 1 burned, 999 read back), and a same-count
rollback of one file was invisible.  Now a file is judged by size
ceiling, then pin, then JSON -- a hostile plant costs one hash,
never a parser -- an unpinned file is a named plant, and opening a
guard verifies every pin whole, fail-closed.  Acts verify only
what they touch, so containment stays: a vault corrupted
mid-session refuses its own acts and no other vault's, a corrupt
ledger never stops signing.  Compaction moved through the journal
at the same generation and head, so ledger, absorbed segments and
their pins move whole or not at all.  Pre-pin state (v1/v2/v3)
upgrades trust-on-first-use once, named: checksums and counts
first, corruption refused rather than pinned; a v4 manifest with
no watermark is refused, never re-witnessed in silence.

`guard_backup.py` is the backup tool: built under the state lock
from exactly the pinned files, each hash judged as copied,
descriptor last, renamed in whole; restore verifies descriptor,
manifest hash and every pin before the target is touched, then
swaps through a marker the next open finishes.  Replay, exact:
where a watermark stands only the backup that meets it (same
generation, same head) restores -- older forgets burned decisions
and spent nonces, newer or divergent may forget acts this history
burned and a head cannot prove ancestry locally; on a fresh disk
no local evidence exists, `--expect-head` and `--min-generation`
are the operator's witness, the report names which witness
decided, and there is no force flag.  Honest limits: pins are
unkeyed, so files, shards, manifest and watermark rewritten
consistently open -- only a head pinned outside the disk closes
that; a fresh restore of an old backup with no external head is
the operator's word, labelled `none_fresh_disk`; opening is now
priced by the whole store, by design; there is no declared ceiling
on the number of files (each file, shard, journal and manifest
entry is ceilinged, the count is the store's own history), and
backup/restore are linear in it with an fsync per file.

Measured on tmpfs, shared machine under heavy parallel load (load
average 8-9, scheduling spikes to ~65 ms, so orders of magnitude;
medians, records ~2.8 KB, before = the v3 code same session).
1,000 vaults, 3,017 pinned files, 3,853,048 store bytes (pins
+476,658 bytes over v3's 3,376,390; manifest 18,970 bytes against
273): open 0.3 ms before -- it read nothing -- against ~500-900 ms
of whole-store audit after; lookup ~0.4 ms against ~1.8 ms
(manifest, watermark, one shard); an act writing one vault and one
decision ~2.4-3.6 ms against ~4.8 ms, and flat in the store
(~4.2 ms at 100 vaults, ~4.9 ms at 1,000), because an act rewrites
the shards it touches, never the tree; snapshot ~300-400 ms
against ~800 ms (every pin, then every file); backup ~2.2-2.7 s,
fresh restore with `--expect-head` ~3.3-4.3 s (verify, copy,
verify, swap, audit).  Hostile: a 1 MB 500,000-deep JSON plant is
refused by its pin inside the open audit, never parsed; an
oversized vault refuses an act in ~2-3 ms by size before the read;
a tampered, truncated, swapped, planted, foreign or journaled
backup is refused whole with the target untouched.  Real signing
acts re-derive CET grids and BIP 340 in pure Python far above the
act numbers; what the open audit buys is that no guard signs from
memory somebody else rewrote, at a price paid once per process.

## The signed external head and the file ceiling (2026-12-18)

Reproducing the unkeyed-pins limit first made it worse than the
sentence above: a vault record edited (counter 1 to 999),
re-checksummed, its pin shard and the manifest's shard hash updated,
reopened and was believed in ~7 ms with generation, act-chain head
and watermark byte-identical -- nothing at open recomputes the chain
from the manifest, so a bare `snapshot()["head"]` pinned outside
the disk, or the backup tool's `--expect-head`, would have believed
the rewrite too.  `GuardNode.export_external_head` now signs with
the guard's own BIP 340 key a digest of the whole audited manifest
(guard, generation, head, counts, every pin-shard hash, pinned-file
count) into a 526-byte statement meant to live off the disk; export
audits every pin first and refuses a path inside the store.  Opening
with `external_head=` verifies the signature against the pinned set
before the store is touched and then refuses by name the consistent
rewrite (same generation and head included), rollback behind the
pin, a store past a stale or replayed head, and a forged, edited,
other-guard, truncated, deep, oversized or missing head.  The match
is exact, because a head cannot prove ancestry: legitimate acts
past the exported head refuse until the operator re-exports, and
dropping the pin to do so is deliberate, never a fallback.  No head
pinned is exactly the unkeyed behaviour above.  Custody of the head
file and the guard key, and export cadence, are external: a head
left on the disk it witnesses, or a signer who holds both, closes
nothing.  The backup tool's bare `--expect-head` keeps the measured
weakness -- open the restored state with the signed head pinned.

The file count gained its declared ceiling: `MAX_STORE_FILES` =
256 shards x 1,024 = 262,144 pinned files, refused at open by
counting directory entries with an early stop (never sorting,
hashing or parsing past it), again on the pins themselves, and at
commit before a guard writes memory its own open would refuse.
Inside the ceiling the open audit stays linear by design; that is
the honest price, now bounded.

Measured under heavy parallel load (load average 12-14, medians, so
orders of magnitude): 1,000 vaults, 2,261 store files -- open
~1,089 ms unpinned against ~1,787 ms pinned, the difference one
pure-Python BIP 340 verification (~996 ms standalone under that
load, paid once per process, never per act); export ~2,876 ms (the
whole-store audit plus one signature); an act ~11 ms, unchanged in
kind.  Hostile: a 5 MB head file refused unread in under 0.1 ms by
the 4,096-byte ceiling; 2,000 planted files refused by count in
~0.9 ms with the ceiling lowered in the bench, against ~5.9 ms for
the pin audit to name them under the real ceiling.

## Head custody: witness before release (2026-12-18)

The residue above -- "custody of the head file and the guard key,
and export cadence, are external" -- reproduced first: a guard
opened against its pinned head released five signatures past it,
manifest, store and watermark were rolled back whole to the pinned
state, the guard reopened believed and signed the same statement
again.  A timer cannot close that; every signature since the last
export stays forgettable.  `head_custody.py` makes the cadence
every act: no result, signature included, is released until the
off-store witness accepted the signed head of the exact manifest
the commit itself wrote, exactly one generation past its last.
Rollback, same-generation fork and unwitnessed gap are refused by
name, the identical head is the idempotent retry, a failed witness
withholds the signature, and the witness key -- never the guard's
-- rotates inside the mechanism with chained, standalone-verifiable
receipts.  The per-act head is signed from the commit's own pins
and exact file-count delta, never a whole-store re-audit: the pins
are hashes, so corruption behind them is still named by the next
audit, and the cheap count is reused only under the identical
generation and pin hashes, re-audited whole otherwise.

Measured on this shared VM (medians; pure-Python BIP 340 alone is
~528 ms a signature and ~801 ms a verification here, so crypto is
the unit): 1,000 vaults, 1,000 pinned files -- act uncustodied
~810 ms, act custodied ~2,305 ms, against ~2,598 ms for a custodied
act on an empty store and ~1,776 ms for one whole-audit export at
1,000 vaults.  Custody's price is therefore three BIP 340
operations an act (head signature, witness verification, receipt
signature) and no store-size term; the linear audit it avoids per
act is the export number, growing with the store.  Custodied open
~3,657 ms (whole audit plus pin, once per process), witness
rotation ~1,107 ms (two signatures), custody file 1,407 bytes
against its declared 131,072-byte ceiling.  Hostile: a 5 MB custody
file refused unread in ~7 ms by the ceiling; truncated, deep,
edited-head and mid-session rolled-back custody files refused by
name in the tests.  Honest price: in this emulation custody roughly
triples a signing act, all of it pure-Python crypto a real
implementation pays in microseconds -- and it is opt-in, so the
uncustodied paths measure exactly as before.

## Guard-set rotation: threshold certificate at the witnessed line (2026-12-18)

The residue named above -- rotating the guard's own key designed
nowhere -- reproduced first as a defect, not an absence: a successor
key over the identical store signed the identical act and body a
second time, because the statement digest folds in the policy set
id and the set had moved.  `guard_set_rotation.py` is the mechanism
only (who chooses a successor, and recovery below quorum, stay the
author's open decisions; below quorum is refused by name): a
certificate signed by 5 of the 7 current guards over the exact
current set digest, fresh successor keys proved held, one boundary
generation per changed guard, applied by the head witness only at
the exact generation it last saw and countersigned into the same
receipt chain.  The decision memory is bridged over every earlier
witnessed set, so the reproduced double-signing is a named replay.

Measured on this shared, contended VM, so process CPU is the honest
unit (wall ran roughly 5-10x CPU under neighbouring fronts; one
pure-Python BIP 340 verification ~190 ms CPU here): building a
certificate, six signatures, ~461 ms; verifying one epoch whole,
six verifications, ~910 ms; the custodian applying it -- chain
verification, boundary, receipt signature, durable write -- ~1,013
ms; reopening custody with one rotation, whole chain and receipts
verified, ~1,484 ms; the successor's first custodied act ~404 ms,
the same three-crypto-operation shape as any custodied act, because
the decision bridge is hashing only (32 epochs of earlier digests
under 1 ms, no cryptography, cached policy set ids).  Certificate
1,637 bytes, custody file 4,186 bytes after one rotation against
the declared 131,072; at most 32 epochs, which with 64 witness
rotations stays far inside that ceiling.  Hostile: a 33-certificate
chain and a certificate carrying 10,000 authorizations refused
together in ~4 ms CPU, counts and shape before any cryptography;
huge integers, duplicate seats and edited custody refused by name
in the tests.  Honest price: custody load re-verifies the whole set
chain once per process, about 0.9 s CPU per epoch in this
pure-Python emulation -- a 32-epoch custody file is therefore slow
to open here, by design rather than by cache, since a cached chain
is a chain whoever edited the file chose; a real implementation
pays microseconds a verification.  Per-act cost does not grow with
epochs beyond the sub-millisecond bridge.

## Vault migration at a rotation: drain and sweep (2026-12-18)

`vault_migration.py` is the old keys' on-chain tail the rotation
slice named, in labelled emulation: an inventory of an old epoch
signed by five of its own guards, vaults draining at the natural
roll or in settlement, escrows swept by the old quorum on their
original fallback clock, retirement only at zero.  Measured on
this shared, contended VM, so process CPU is the honest unit (wall
ran roughly 5-10x CPU; pure-Python BIP 340 is the unit throughout):
opening a ledger, one rotation epoch verified whole, ~1,371 ms;
attesting a two-coin inventory, five verifications and both scripts
re-derived, ~736 ms; a migration roll applied, seven verifications
(five old guards, both parties), ~1,049 ms; an escrow sweep, five,
~748 ms; the account, under a millisecond.  Per act the price is
its quorum: coins are a dict by outpoint, and the live (vault,
kind) name set is built once per act or inventory, never scanned
per coin -- the first draft's per-admission scan would have priced
a 4,096-coin inventory quadratically for a set lookup, caught in
the adversarial pass before it shipped.

Hostile, counts and shape before cryptography or derivation: a
4,097-coin inventory, 10,000 signatures and a 5,000-digit integer
refused together in ~0.5 ms CPU; a 4,096-coin inventory with no
quorum refused in ~163 ms, which is cheap shape-checking of every
coin and *no* script derivations -- the quorum is verified before
any Taproot tweak, so an unauthenticated list cannot price the
process at 4,096 tweaks.  Honest price of the authenticated path:
ten distinct-party vault script derivations measured ~892 ms CPU
including the fixture's own party-key derivation, so a genuinely
signed inventory near the 4,096 ceiling is minutes of pure-Python
curve work, linear in coins and paid once per epoch -- a real
implementation pays microseconds a tweak.  No cache is trusted
across processes for a script, for the same reason no chain is:
a cached script is a script whoever edited the file chose.
"
## Migration inside custodied decision memory (2026-12-18)

`custodied_migration.py` burns each quorum-signed migration act as
one immutable decision slot plus a content marker in the successor
guard's store, released only once the head witness accepts it.
Measured on this shared, contended VM (process CPU the honest unit;
wall ran roughly 5-8x CPU under neighbouring fronts, pure-Python
BIP 340 the unit throughout): opening the custodied memory empty,
witnessed chain verified, ~899 ms; recording a two-coin inventory
(five verifications, both scripts re-derived, one witnessed commit)
~1,087 ms; a migration roll, seven verifications, ~1,354 ms; an
escrow sweep ~1,030 ms; retirement at zero ~1,070 ms -- each act
its quorum plus the same three-crypto-operation witnessed commit
any custodied act pays, two decision files an act (8 files, 10,005
bytes for the four-act drain), no scan of earlier acts: the slot
and content marker are two key lookups under the lock, and
validation and cryptography run off it.  Restart is the honest
price, stated: rebuilding the four-act drain from a fresh node
~4,558 ms CPU, because every quorum is re-verified and every
receipt re-proved from the pin-audited store, linear in acts -- a
cached ledger is a ledger whoever edited the file chose, the same
bargain custody makes for its set chain.  A drain near the declared
65,536-act ceiling is therefore slow to reopen in this emulation
and fast in a real implementation, where a verification is
microseconds; per-act cost does not grow with acts already burned.

Hostile: a 4,097-coin inventory refused by its count before any
script derivation or copy, ~303 ms CPU end to end -- and nearly all
of that is not the list but burning the refusal itself through the
witnessed path (head signed, verified, receipt signed), the same
price every refused custodied act pays in this tree; the count
check alone was sub-millisecond when the ledger was measured.  A
flood of hostile acts is therefore priced at one witnessed refusal
each, bounded in memory by the refusal ledger's ceilings, never at
a derivation, a quorum or the store lock.  Below quorum, a tampered
inventory, the wrong epoch, a forked chain head, a future clock, a
stale process's taken slot, a sequence gap and a disk edit are each
refused by name in the tests.

## Buffered successor bundle and migration bytes (2026-12-18)

`buffered_migration.py` verifies a migrating vault's successor whole
and puts exact transaction bytes inside the signed, custodied act.
Measured on this shared, contended VM, process CPU the honest unit
(wall ran roughly 5x CPU): verifying the buffered migration roll
whole -- old terms bound to the inventoried coin, attested price,
successor setup under the current set, exact 307-byte roll
re-derived, then the 12,663-entry bundle (63,315 guard signatures,
structural plus distinctness) and 603 CET transactions byte for
byte, 602 distinct -- ~691 ms CPU, the bundle last so a diverting
roll is refused before it.  The ledger judging the body alone
(scripts re-derived, bytes re-parsed strict, conservation) ~7 ms;
an escrow sweep body, 135 bytes, ~77 ms, most of it one pure-Python
Taproot tweak.  Restart re-proves quorum, clocks, conservation and
bytes per act, never the bundle entries the store does not hold.

Hostile, counts and sizes before derivation or cryptography: a
253,260-entry bundle and a 1 MB transaction each refused in ~0.1 ms
CPU by the declared ceilings (12,663 entries, 603 CETs, 16 top-ups,
4,096 transaction bytes -- the largest honest shape is 17 inputs
and 5 P2TR outputs, well under a kilobyte, so the ceiling refuses
nothing honest and prices nothing by the submitter).  Tampered
bytes meet the strict parser and the re-derived outputs in ~8 ms.
No size here is unbounded: what is not capped is the number of acts,
which custodied memory already caps at 65,536 a chain.

## Migration sighashes and witnesses (2026-12-18)

`migration_sighash.py`, process CPU on the shared, contended VM,
best of five.  A signing plan -- the ledger judging the act whole,
leaf and control block re-derived and judged, coin and top-up
sighashes -- ~150 ms for the 307-byte roll and ~151 ms for the
135-byte sweep, nearly all of it pure-Python Taproot tweaks; either
sighash alone is ~0.02 ms.  Assembling the roll witness (eight
BIP-340 verifications: five guards, both parties, the top-up owner)
~1,283 ms, verifying witnessed bytes from anywhere ~1,341 ms -- the
stdlib reference arithmetic, named, not a production shape; the
Rust gate is.  Sizes, measured: roll 307 bytes non-witness, 1,179
witnessed, 525 vbytes, its 1,000-sat fee 1,904 milli-sat/vbyte;
sweep 135, 840, 312 vbytes, 3,000 sats at 9,615.  The ledger caps
fees in basis points and never judged virtual size; the summary now
reports the rate, and a fee a node would not relay remains possible
on paper until the regtest round prices it.

Hostile: a 1 MB witnessed blob refused in ~0.02 ms by the declared
8,192-byte ceiling before parsing, 10,000 guard entries in ~0.03 ms
by count before the act is re-derived (147.9 ms when the count ran
after the context; moved, same refusal).  A garbage signature in an
otherwise honest witness costs the honest verification, ~1,364 ms,
bounded by seven seats, sixteen top-ups and the byte ceiling --
nothing here is unbounded, and no regular expression exists in the
module.

## Guard sighash signing under decision memory (2026-12-18)

`migration_signing.py`, process CPU on the shared, contended VM,
best of three.  One guard act -- ledger judging the body whole,
sighash/leaf/control re-derived, every input outpoint read from the
pinned store under the lock, one BIP-340 signing, the burn commit --
~247 ms for the sweep and ~247 ms for the roll, most of it the
plan's pure-Python Taproot tweaks; the locked section is at most 17
pinned decision reads, one signing and one commit.  Re-releasing
the burned signature ~305 ms (the plan again, plus BIP-340
re-verification of what memory holds); an equivocation refusal,
burned into the refusal ledger, ~160 ms.  Hostile memory: a
decision file grown past the store's 16,000,000-byte ceiling
refused in ~5 ms by size before parsing, a corrupted one by its
pin -- the store's declared ceilings, reused, nothing new and
nothing unbounded.  Counts are the ledger's (16 top-ups, 4,096
transaction bytes) and no regular expression exists in the module.

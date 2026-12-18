# The external fee input: a pool instructed dry, still payable

Council decision, 2026-12-18. Labelled emulation only; no mainnet,
no real funds, no L2 or wrapped-BTC direction chosen (that remains
the author's open decision). This closes the residue
`MULTICOIN_PAYOUT_DECISION.md` named: "A pool instructed to the last
satoshi cannot pay its own fee. That is the honest price of the fee
having an owner: when nothing un-claimed remains, execution needs a
zero fee, an external fee input or child-pays-for-parent, and none
of those is designed here — fee bumping included. A foreign fee
input is exactly what the exact-inputs rule refuses today, on
purpose, until a design says whose coin it is and what it may claim
back." This design says whose coin it is and what it may claim back.
Replacement fee bumping, package relay and the weight-derived cap
stay named below.

## The hole, measured

Coins of 190,000 and 10,000 satoshis, instructions of 99,900 and
99,700 outstanding, 400 satoshis un-claimed. The first payout at a
pool fee of exactly 400 — the most the pool may honestly give — left
one coin of 99,700 against the second instruction of 99,700 and zero
un-instructed satoshis: a pool instructed to the last satoshi, not
as an edge case but as the ordinary end of every pool that pays
everyone. The guards then executed honestly beside a 5,000-satoshi
earmarked fee coin — the holder exact at 99,700, a 500-satoshi fee,
4,500 back to the payer, six confirmations — and no record could
book it. Version 3 did not exist; version 1 refused the foreign
input. The coins had moved correctly and the books could only say
the pool was dead, which is the failure change re-booking exists to
end, one fee later.

## The well-defined case, and the choices inside it

- **Version 3 names the pooled coins and one fee coin.** One to 64
  distinct pooled coins in outpoint order, beside one
  `fee_outpoint` that is none of them. The version is distinguished
  by the fee coin, not the coin count, so its pooled side may be one
  coin; a payout with no fee coin keeps version 1 or 2 exactly, and
  stores and log entries written before this slice replay as they
  did. Inputs are the pooled coins whole, in order, and the fee coin
  last — a second fee coin, an unnamed one, a duplicate, or the fee
  coin out of place books nothing.
- **Earmarked, not any foreign coin.** The fee coin is read from the
  canonical chain — the block that made it, since a confirmed
  payout has already spent it — under its own fee script and one
  payer commitment, and it is not a pooled coin. Inputs in this
  emulation are unsigned, so the earmark is what stands where the
  payer's signature stands in a real transaction: a coin somebody
  deliberately put aside to pay fees. That is exactly why a vault
  lock, a hedge-provider or fund leg, another escrow coin, a payout
  or an uncommitted stranger can never be swept in and called
  "external". Anyone may earmark a coin; paying the fee buys no
  custody, because moving escrow coins still takes the guard
  threshold.
- **Each side conserves alone, to the satoshi.** Parents are the
  executed instructions plus the escrow change, the pool's fee zero
  — never shared, never topped up. A mixed fee would let an external
  coin mask pool satoshis leaking to miners (measured in the tests:
  100 of the holders' satoshis beside a 10,000 coin), and a generous
  coin donate principal into the escrow change and call it a fee;
  neither is an accounting anyone can re-prove, so one satoshi
  either way refuses. The coin is its fee plus its payer's change.
  Beneficiaries receive exactly the instructed satoshis, as in every
  shape: the fee is never theirs to pay here.
- **The same pinned cap, a positive fee, no dust change.** 1 to 1,000
  satoshis, whatever the input count. A fee coin that pays nothing
  is a version 1 or 2 payout in costume; while consent is an earmark
  and not a signature, an uncapped difference would burn the payer's
  coin to miners at the guards' discretion, so the cap that protects
  the holders protects the payer until a signature can. Fee change
  is absent (the coin spent whole) or at least 546 satoshis, the
  classic dust floor as pinned emulation policy: fold dust into a
  fee still under the cap, spend the coin whole, or bring a coin
  that leaves a real remainder. A coin too small for the fee cannot
  dip into the pool for the rest — that is the mixed fee again.
- **The payer's change goes back to the payer, and is not booked.**
  At most one fee-script output, last, carrying the fee coin's own
  commitment: never the pool, never a beneficiary, never whoever
  presented the record. It is deliberately not required unspent or
  mempool-clear, because the books do not hold it — the payer may
  already have spent it, a child paying for this parent through that
  output included, and requiring it would let the payer's own next
  transaction brick the holders' books. The escrow change keeps the
  opposite rule, unspent and clear, because the pool does book it.
- **Nullifiers in the log, re-proved on every load.** The entry
  carries the fee coin, its satoshis and commitment, the fee and the
  change; the replay refuses a mixed fee of one satoshi, a fee over
  the cap, dust, a coin that does not conserve, the pool's own
  outpoint as the fee, or a change outpoint anyone has used. One fee
  coin pays for one payout; its change is a new earmarked coin and
  may pay for a later one, only at the satoshis and commitment the
  entry that made it booked, so a hand-edited store cannot inflate a
  payer's coin or hand it to another payer between payouts; no
  outpoint is ever both the pool's and a payer's. The producer
  refuses a fee coin the log already spent, so a reorg that
  resurrects one on the canonical chain cannot book an entry the
  store's own replay would refuse on the next load.

Measured after: the dry pool above books exact — holder 99,700,
pool fee 0, external fee 500, 4,500 to the payer's commitment in the
UTXO set, pool zero and no coins, replay of the execution refused.
A 1,000-satoshi fee against 400 un-claimed shorts nobody and leaves
the 400 pooled to the satoshi, where the pool's own fee would have
shorted a holder by 600. The payer's change pays for the next
payout; a coin spent whole and change exactly at 546 book; a child
spending the fee change before booking bricks nothing.

## Consent is a signature, later the same day

The paragraphs above describe version 3 as built; its earmark
sentences are superseded by this section, which closes the residue
they named. Measured before, on the version 3 code: a stranger's
10,000-satoshi earmarked coin beside the two instructions above, a
presenter holding no key and signing nothing, a fee of 1,000 — the
whole pinned cap — booked whole, 9,000 back to a commitment nobody
had proved they owned. The bounds worked exactly as designed and
consent was still nobody's.

- **The coin carries the key.** The fee script is version 2 and its
  commitment is the payer's x-only BIP 340 key itself, read off the
  canonical chain, not a hash of a plain id and never a key presented
  beside the record. The one curve implementation in the repository
  signs and verifies, as holder claims and judge consents already do;
  no new cryptography and no new dependency.
- **One coin, one payout, one ceiling.** The version 4 record carries
  that key's signature over a domain-separated canonical body: the
  pinned genesis fingerprint, the fee outpoint and its satoshis, the
  payer key named again as the change destination, the pooled parents
  with their satoshis, the executed instructions (nullifier, the
  destination each holder signed, satoshis), the escrow change, and
  the most fee authorised — 1 to 1,000 satoshis, the smaller of the
  signed ceiling and the pinned cap winning. Parents and instructions
  in their one order whatever order the signer listed. Deliberately
  not the transaction id and not the booking sequence: a ceiling
  consent can be signed before the transaction exists, the guards
  choose the fee up to the ceiling when they broadcast, a replacement
  inside the ceiling needs no second signature, a consent can even be
  signed after confirmation because the body is history, and no
  record booked first can kill it by taking a sequence number. What
  the payer gives up against a SIGHASH_ALL input signature is the
  exact fee inside the ceiling and the output order, and the books
  pin the order themselves.
- **Verified twice, from different evidence.** The producer verifies
  only after the chain and the books have stated what the payout is,
  never against the presenter's account of it, and refuses whole: no
  partial booking, no sequence consumed. The log stores the consent
  with its genesis, and the replay re-proves the signature from the
  entry alone, pinned to the system's genesis on every load and
  booking. A store edited to swap an instruction of the same
  satoshis and destination — invisible to the books alone — hand the
  coin to another key, or raise the fee past the ceiling has no
  signature for the entry it now is. A fee raised *inside* the signed
  ceiling replays, honestly: it is inside what the payer authorised,
  the chain truth was the producer's check, and the replay never saw
  the chain.
- **Version 3 is refused, not amended and not kept readable.** The
  repository's own precedent is the priced settlement: keeping the
  old shape acceptable keeps the omission loophole, and here it would
  keep it twice — a version 3 record at the producer, an unsigned
  entry a hand-edited store could write at the replay. The cost was
  measured before choosing: version 3 lived hours in labelled
  emulation, no store, fixture or second test file in the repository
  carries an external fee entry, and the one test file's fixtures now
  sign legitimately instead of any check being loosened. A store
  written by version 3 in those hours refuses to load rather than
  replay unsigned; with real money that trade would need a migration,
  and there is none here to migrate.

Measured after: one confirmed payout, the payer's 10,000 coin at a
500 fee, faces twenty-one consents that are not that key's signature
over that payout — version 3 itself, none, extra fields in consent
and record, ceilings of zero, 1,001 and a bool, a short and an
uppercase signature, the presenter's own key over the right body, one
nibble moved, the ECDSA malleation, a real signature one satoshi of
ceiling short, and real signatures replayed from another instruction
set, coin set, fee coin, system, escrow change, coin size, change
destination and holder destination — and books nothing for any of
them, sequence and pool unmoved. The honest consent then books the
same transaction at a fee exactly at its ceiling, the signature also
verified by hand in the test (the canonical body stated there, BIP
340 direct), the replay re-proving it pinned to this genesis and
refusing it in another. The spent coin's consent reused for its
change's payout refuses; a fresh one books.


## Named residues, not hidden

- **Fee bumping and child-pays-for-parent are only half here, the
  accounting half.** This chain has no sequence numbers, mempool
  fees, weight or package relay, and booking sees only the
  transaction that confirmed six deep. A replacement that adds a fee
  coin or raises the fee books if the final transaction conforms,
  and a child may spend the payer's fee change — the natural anchor
  — without bricking the books; whether a real mempool would relay
  either, at what fee rate, is not emulated and not claimed. A child
  spending the *escrow* change is the opposite: that coin is booked,
  must be unspent, and such a child refuses the record, so a real
  deployment must direct child-pays-for-parent through the fee
  change or a payout output, never the pool's change. The 1,000 cap
  also bounds any bump, which is the next residue.
- **The cap and the dust floor are policy, still.** 1,000 satoshis
  and 546 are pinned emulation numbers; tag scripts have no weight.
  A real deployment must re-derive both from transaction weight, a
  fee-rate ceiling and the actual scripts — and then re-make the
  argument for capping a voluntary external fee at all, because a
  signed payer in a congestion spike may honestly need more than
  any cap chosen in calm weather. The payer signs now, so the cap is
  no longer protection; it is policy these books can judge, standing
  above the signed ceiling until a real deployment decides the
  ceiling alone should govern a payer's own money.
- **The signature governs the books, not the chain.** Inputs in this
  emulation are still unsigned: a spend of the fee coin — or of the
  pool's coins — that nobody signed can still confirm on the emulated
  L1, and what it cannot do is enter the accounting or move the
  pool's records past the spent coins. In a real transaction the
  payer's input signature is custody itself and the consent record is
  the books' copy of it; here only the copy exists, and no custody is
  claimed for it. Custody and censorship are unchanged: the guards
  still choose which instructions execute and when, a consent has no
  expiry while its coin and instructions live (spending the coin is
  the payer's revocation), and an external fee removes the guards'
  fee excuse, not their discretion. The change returns to the coin's
  own key, so reused change links payouts to one payer; a real
  deployment owes fresh keys per coin, a designated fresh change key
  inside the signed body, and a fee-reserve policy — a coin set aside
  in advance, sized so its change is never dust.
- **Conformance is still ex ante.** A confirmed payout with dust fee
  change, a mixed fee, a fee over the cap or over the signed ceiling,
  or a payer whose key is lost before signing, books nothing, however
  honest the intent, and the pool's records refuse until a
  conforming execution exists — the same edge the pool-only shapes
  already had, now with more ways to build the transaction wrong.
  A late signature is the one repair the design allows, because the
  body carries no sequence and no transaction id. The guards' wallet
  must construct version 4 exactly; these books verify, they do not
  forgive.
- **No mixed fee, on purpose.** 400 un-claimed pool satoshis and a
  600 fee coin cannot make a 1,000 fee. The honest paths are a pool
  fee the un-claimed cover, or a coin that covers the fee alone;
  splitting the difference is precisely the ambiguity that let a
  capped fee short the last holder, and it stays refused until a
  design can re-prove each side without trusting the presenter.

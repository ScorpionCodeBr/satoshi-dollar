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
  any cap chosen in calm weather. Until the payer signs, the cap
  stays.
- **Consent is an earmark, not a signature.** Anyone can spend an
  earmarked coin in this emulation, as anyone can spend anything;
  what the rules bound is the damage the books will bless — at most
  the capped fee, the remainder back to the payer's commitment.
  Custody and censorship are unchanged: the guards still choose
  which instructions execute and when, and an external fee removes
  their fee excuse, not their discretion. The payer commitment is a
  plain id, reused change links payouts to one payer, and a real
  deployment owes fresh addresses and a fee-reserve policy — a coin
  earmarked in advance, sized so its change is never dust.
- **Conformance is still ex ante.** A confirmed payout with dust fee
  change, a mixed fee or a fee over the cap books nothing, however
  honest the intent, and the pool's records refuse until a
  conforming execution exists — the same edge the pool-only shapes
  already had, now with one more way to build the transaction wrong.
  The guards' wallet must construct version 3 exactly; these books
  verify, they do not forgive.
- **No mixed fee, on purpose.** 400 un-claimed pool satoshis and a
  600 fee coin cannot make a 1,000 fee. The honest paths are a pool
  fee the un-claimed cover, or a coin that covers the fee alone;
  splitting the difference is precisely the ambiguity that let a
  capped fee short the last holder, and it stays refused until a
  design can re-prove each side without trusting the presenter.

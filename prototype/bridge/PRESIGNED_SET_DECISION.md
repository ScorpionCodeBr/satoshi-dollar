# The authorized set is presigned CETs, re-derived at birth

Decision, 2026-12-18. The residue the birth-certificate slice named
exactly: "the authorized set is still judge-signed, not presigned
here." The first half of that closes; this note states which half,
because the obvious reading of "presigned" would have faked the
rest.

## Measured before

Every judge of the shard already signed the theft terms at birth —
all of them, stricter than a quorum — so "signed by a quorum of the
pinned judges" was never the gap. The gap was what they signed: the
honest test world itself was born on `authorized_txids =
["aa" * 32]`, a bare txid nothing anywhere showed was a transaction,
spent this lock, or paid anybody the terms promise. Real signatures
filtering a claim.

## What stands

Record version 5. The theft bundle carries `presigned`: one entry
per authorized txid, a declared outcome price and the transaction
itself. Before any chain is hashed, the birth re-derives each
transaction from the record's own terms — the exposure the lock must
hold to the satoshi, the settlement waterfall, this vault's leg
commitments, this outpoint as the only input, kind `escrow`, empty
data, byte for byte the transaction the compelled-settlement path
verifies when it lands at that price — and demands the presented
bytes match whole, and the txids of the rebuilt set equal the
judge-signed authorized set exactly. The waterfall moved unchanged
to `cet_terms.py`, shared by both ends of a vault's life, because
two copies would be two waterfalls the day one was edited; the exits
module re-exports its surface and translates the refusal type.

Refused by name, nothing booked, no sequence consumed, each tested
with the terms re-signed by every judge where a stale signature
could have done the refusing instead: a bare txid beside one honest
CET, one satoshi moved from the holder to the hedge provider,
another vault's CET over another lock, this vault's CET at a price
it does not settle, a tail carried twice (two low outcomes derive
one transaction; an honest grid carries it once), the version 4
record, a missing judge, an unpinned fourth signer. The honest path
is tested past birth: a presigned CET lands on the canonical chain,
buried and threshold witness-signed, and presented as a theft it is
refused by the signed set, bonds untouched. Expected outputs are
stated from the arithmetic in the test (exposure 2,000,580, holder
1,000,000, hedge provider 1,000,252, fund 116, fee 212), never read
from the producer. The registry stores the outcome prices, not the
transactions — the CETs re-derive from prices and terms — and every
loader refuses a store whose vaults carry no prices matching their
signed set, so a store born on bare txids does not resume.

## Speed, measured on shared CPU

Whole test-world mint before: 23.8 s at load ~4.4, dominated by
whole-chain validation and pure-Python ECDSA, as before; the added
verification is measured on its own, load ~6.7-9.0: a 3-outcome set
0.003 s, 603 outcomes 0.10 s, the 10,000 ceiling 1.6 s — linear in
the set, about 0.6 MB of hex at 603 and 9.9 MB at the ceiling,
which is the presenter's record, not the store (prices only).
Hostile shapes refuse by length or bound first: 100,000 entries,
a 200,000-digit outcome price and a 100 KB transaction each under
0.0001 s; a ceiling-sized garbage set 0.09 s, because caller hex is
never scanned or decoded — it is compared, as a string, against the
re-derived bytes, and the first entry that is not a CET ends it. The
worst honest-shaped cost is the ceiling itself, 1.6 s, declared.
Ceilings: 10,000 outcomes (the authorized set's own), 4,096 bytes a
transaction (a re-derived CET is about 500), outcome price at most
10**12 cents — policy, not a market claim.

## What this is not, exact

- **No adaptor signature.** Emulated L1 inputs are unsigned; no
  script enforces who may spend. "Presigned" here is the committed,
  judge-signed, independently re-derived set. The spendable
  signature is the regtest vault's and the FROST fronts' work, and
  joining their transaction format to this one remains the named
  residue it already was.
- **No grid completeness.** Which outcome prices a production vault
  must cover — the regtest vault's 603, the tails, the step — is the
  grid front's decision. A minimum count or a price list invented
  in this verifier would be a policy wearing a verification's name,
  so a one-CET set is a true set and an insufficient grid, and this
  module says only the first. That is the next named slice, and it
  needs the grid definition, not more verification.  Closed
  2026-12-18 in `GRID_COMPLETENESS_DECISION.md` (record version 6,
  the guarded vault's 603 outcomes demanded whole); this note
  stands as the version 5 record.
- **The continuous settlement path is unchanged.** A compelled
  settlement at an attested price between grid points still books,
  and at proof time it is the books' own legitimate spend, not a
  member of this set. Restricting exits to the presigned set is the
  quantisation decision above, taken whole or not at all.
- **Rolls and refunds are not in the set.** A roll successor spends
  the lock beside coins that do not exist at birth; no refund
  transaction exists in this emulation at all. Both stay where they
  were: booked spends the proof door already refuses as thefts, and
  an unbooked legitimate spend outside the set, witness-signed,
  remains indistinguishable from a theft — the contract's declared
  price, narrower now by exactly the CETs.
- Beneficiaries static, seizure prices caller attestations, custody
  of tribunal units not claimed, the author's rollup/L2 and
  wrapped-BTC decision untouched.

No real money, no mainnet, no deploy, no token. Test keys only.

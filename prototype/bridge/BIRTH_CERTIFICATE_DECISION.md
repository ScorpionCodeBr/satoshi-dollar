# Birth certificate and mandatory theft registration

Decision, 2026-12-18. The residue the funding side named exactly:
"the bridge caller still pins no key and signs no birth certificate,
and theft registration is still not mandatory at birth." Both close
here, in labelled emulation, and this note states what the obvious
reading of each would have faked.

## Measured before

A genuine wired mint in the test world booked 100,000 cents with
`birth_proof` None, on a ledger whose regime said `required: False`:
the engine's certificate gate existed, the funding minter satisfied
it, and this caller simply never declared it, so the emulated
production path booked an opaque outpoint string. The vault then
stood unregistered until somebody chose to register it — the window
`THEFT_WIRING_DECISION.md` named, with only an attested halt in it.

## The key and the certificate

Construction pins `birth_verifier_secret` or there is no system: no
per-birth key argument, no rotation method, and a key that is also a
judge's, an oracle's or a tier key is refused by x-coordinate, so
nobody verifies their own consents or prices. Genesis declares the
engine's birth-proof regime at six confirmations and the verifier
enters the genesis fingerprint (v4), so a store born under another
key — or under v3, with none — is refused, never upgraded by loading
it. A birth signs the v4 certificate only after this module's checks
passed whole (lock, live, price, consents, bonds, predecessor, theft
terms), over the ledger's own coverage and bond derivation, never a
caller satoshi; the engine re-derives and verifies it independently
in the booking — pinned key, ledger identity, every bound field,
depth. No live, no signature, and a booking refusal hands out no
certificate, traceback included, for the funding minter's stated
reason. Tested end to end: the process signing with a swapped key is
refused by the engine ("not pinned"), nothing burned, and the same
record births under the pinned key.

The trust statement, not hidden: the secret lives in this process,
test keys only, no HSM or signing service. Whoever holds it can sign
a lock this module never verified. The certificate proves the pinned
key signed these exact terms and that the engine re-derived the
charge they name; it does not prove the chain work happened anywhere
but in this call, and it is not a contract state proof, SPV, or a
validity proof. A raw ledger nobody declared anything on still takes
an opaque string, labelled there; this path never builds one, and
the direct door into *this* ledger refuses it.

## Registration at birth, and why it was possible

`THEFT_WIRING_DECISION.md` said mandatory registration "needs
presigned spends this emulation does not have." That conflated two
things. The authorized set indeed cannot be enumerated here — future
settlements are built at prices nobody knows. But the terms the gate
re-derives from the charge are all fixed before the charge exists:
contract and threshold are genesis pins, coverage is the gate's own
published function of the exposure the lock must hold to the satoshi
(3,000,870 sats on the test vault), liability and outpoint are the
consented record's, the tip is the chain the judges are shown. So
every shard judge signs the exact terms before the birth
(`birth_theft_terms`, a prediction, never a promise), record version
4 carries them, and the gate books charge and registration in one
atomic step or neither. The signed tip must be an ancestor of the
canonical chain the birth verified — lock buried and unspent there,
still live at the birth tip — or a block arriving during the signing
ceremony would brick every honest birth; the test signs, adds two
blocks, and births at eight confirmations. A fork's tip, a coverage
the lock does not derive, one forged judge signature, a missing
judge, an absent bundle and a version 3 record each birth nothing
and burn nothing; a second registration after birth is refused, not
renegotiated. Every loader also refuses a store whose registry holds
a vault born without a certificate or a registration.

What mandatory registration does not make true: the authorized set.
It stays the judge-signed supplied part, filtered by every judge's
signature and by the books' own legitimate spends at proof time, and
an unbooked legitimate spend outside it, witness-signed, is still
indistinguishable from a theft — the contract's declared price.
Closing that needs the presigned CET set, which is other work, and
nothing here claims it. Beneficiaries are static, seizure prices
caller attestations, custody of tribunal units not claimed, six
confirmations at emulation difficulty are not the contract's 144.

## Speed, measured on shared CPU

Whole test-world mint: 6.8 s before (load ~2.5), 9.1 s after (load
~1-2.6) — not a clean pair, and stated as such. The added work is
real and named: the commitments preview re-derives the tribunal
chain a third time, the registration re-validates the L1 prefix
(0.003 s at nine blocks, linear in the chain, as every birth here
already is), and pure-Python ECDSA signs and verifies. Correctness
bought with re-derivation is this path's existing shape; the signed
checkpoint is the named way out, not built into a live path.
Hostile shapes refuse by length or type before any chain work:
100,001 authorized txids 0.050 s, a 200,000-digit coverage 0.0003 s
(by bound, never by formatting the caller integer), 10,000
beneficiaries 0.0002 s, an absent bundle 0.0001 s. Ceilings declared:
10,000 authorized txids, 256 beneficiaries (the gate's own) — an
emulation ceiling, not a proof about how many CETs a production
vault needs. Every birth's event log now also carries the L1 prefix
the judges signed, beside the whole tribunal chain it already
carried: store size and audit-replay time grow with both chains,
bounded by the chain ceilings, and that is a limit, not a feature.

## Limits, exact

- One verifier key, in this process, no rotation, no threshold
  signing, no HSM. Rotating it is a new genesis.
- The certificate binds this ledger's identity; a genesis cloned
  whole shares it by construction, as the engine states.
- The funding tracker's certificate and this one are still two
  callers over two chain shapes; one transaction format remains the
  named residue (`BIRTH_LIVE_DECISION.md`).
- Guard custody, censorship of records, data availability, and the
  author's rollup/L2 and wrapped-BTC decision are unchanged; nothing
  here chooses them.

No real money, no mainnet, no deploy, no token. Test keys only.

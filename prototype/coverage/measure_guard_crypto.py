"""Whole-bundle real-signature measurement (gap item 2, 2026-12-17).

Builds one buffered vault's entire committed bundle with REAL guard
adaptor signatures -- 21 subsets x 603 outcomes x 5 guards = 63,315
signatures over the 603 CETs' BIP-342 sighashes, each entry locked to
its own announced point -- and verifies it whole through
``guard_crypto.verify_buffered_bundle_crypto``, printing measured
times.  Minutes in stdlib Python, so this is a measurement script
with a reported run, not a unit test; the unit tests lock the
equation to Rust-printed bytes and run every attack at entry level.

Test keys only.  Nonces and announced scalars are deterministic
incremental test values (a real signer uses musig2's seeded nonce
derivation and real FROST announcements; incremental nonces under a
real key would be a key leak, and nothing here is a signer to copy).
What is measured is the verifier, and that a whole honest bundle
passes it -- the complement of the unit tests' refusals.

Reported run, 2026-12-17, on a shared and contended VM (wall time,
not a benchmark claim): 12,663 entries / 63,315 real signatures
built in 212.0s, verified whole in 453.9s (7.17 ms/signature,
tables and form checks included), 602 distinct CETs, every
signature and announced point checked.

Signet/test design only: no mainnet, no real funds, no token.
"""
import hashlib, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import buffered_coverage as bc, combined_coverage as cc, guard_crypto as gc
for _p in ("satd-oracle", "frost", "guard"):
    sys.path.insert(0, str(HERE.parent / _p))
import bip340, outcome_v2 as ec, taproot_scripts as ts

N, G = bip340._N, bip340._G
H = lambda *p: hashlib.sha256(b"".join(  # noqa: E731
    x if isinstance(x, bytes) else str(x).encode() for x in p)).digest()
compressed = lambda q: (b"\x02" if q[1] % 2 == 0 else b"\x03") \
    + q[0].to_bytes(32, "big")  # noqa: E731


def main():
    t0 = time.time()
    secrets = {i: int.from_bytes(H("measure-guard", i), "big") % (N - 1) + 1
               for i in range(1, 8)}
    pubs = {i: ec._jac_mul(secrets[i], G) for i in secrets}
    keys = tuple(pubs[i][0].to_bytes(32, "big") for i in range(1, 8))
    user, hp = bip340.compressed_pubkey(H("measure-user")), \
        bip340.compressed_pubkey(H("measure-hp"))
    p2tr = lambda s: b"\x51\x20" + H(s)  # noqa: E731
    scripts = bc.SettlementScripts(p2tr("h"), p2tr("l"), p2tr("f"), p2tr("u"))
    terms = bc.BufferedTerms(9_000_000, 1_000_000, 6_393)
    funding = H("measure-funding").hex()
    cets = bc.expected_cets(terms, scripts, 1_000, funding, 0)
    pairs = tuple((c.outcome_index, c.raw) for c in cets)
    leaf, vault = ts.guarded_leaf(keys, user, hp), ts.vault_script(keys, user, hp)
    sighashes = gc.sighashes_for_cets(pairs, terms.total_sats, vault, leaf)
    effective = {i: secrets[i] if pubs[i][1] % 2 == 0 else N - secrets[i]
                 for i in secrets}

    # Announced points and nonces by incremental addition (test only).
    announced, entries = {}, []
    t_scalar = int.from_bytes(H("measure-points"), "big") % (N - 1) + 1
    t_point = ec._jac_from_affine(ec._jac_mul(t_scalar, G))
    step = ec._jac_mul(1_000_003, G)
    k = int.from_bytes(H("measure-nonces"), "big") % (N - 1) + 1
    nonce_jac = ec._jac_from_affine(ec._jac_mul(k, G))
    nonce_step = ec._jac_mul(999_983, G)
    for subset, index in cc.expected_entries():
        point = ec._jac_to_affine(t_point)
        announced[(subset, index)] = compressed(point)
        t_point = ec._jac_add_affine(t_point, step)
        sigs = []
        for guard in (1, 2, 3, 4, 5):
            nonce = ec._jac_to_affine(nonce_jac)
            adapted = ec._jac_to_affine(
                ec._jac_add_affine(ec._jac_from_affine(nonce), point))
            kk = k if adapted[1] % 2 == 0 else N - k
            e = int.from_bytes(bip340._tagged_hash(
                "BIP0340/challenge",
                adapted[0].to_bytes(32, "big") + keys[guard - 1]
                + sighashes[index]), "big") % N
            sigs.append(compressed(nonce)
                        + ((kk + e * effective[guard]) % N).to_bytes(32, "big"))
            k = (k + 999_983) % N
            nonce_jac = ec._jac_add_affine(nonce_jac, nonce_step)
        entries.append(cc.BundleEntry(subset, index,
                                      announced[(subset, index)],
                                      (1, 2, 3, 4, 5), tuple(sigs)))
    t_built = time.time()
    print(f"built {len(entries)} entries, "
          f"{len(entries) * 5} real signatures in {t_built - t0:.1f}s",
          flush=True)
    summary = gc.verify_buffered_bundle_crypto(
        entries, terms, scripts, 1_000, funding, 0, pairs,
        guard_xonly=keys, user_pubkey=user, hp_pubkey=hp,
        announced_points=announced, vault_script=vault)
    t_done = time.time()
    print(f"verified whole in {t_done - t_built:.1f}s "
          f"({(t_done - t_built) / summary['guard_signatures_verified'] * 1000:.2f} ms/signature, "
          f"tables and form checks included)")
    for key in ("entries", "subsets", "outcomes", "guard_signatures_verified",
                "announced_points_pinned", "distinct_cet_transactions",
                "vault_sats"):
        print(key, summary[key])


if __name__ == "__main__":
    main()

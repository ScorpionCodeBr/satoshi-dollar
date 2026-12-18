"""Measured setup numbers for DECISION.md.  Run, do not quote from memory.

What is measured here, exactly:

* the council table (enumerated by ``combined_coverage.alternatives``);
* whole-bundle verification time over a full synthetic bundle of the
  right shapes and sizes (bytes are deterministic hashes, not
  signatures -- cryptographic verification is the Rust gate's job
  and is NOT measured here);
* pure-Python BIP-340 signing time from ``satd-oracle/bip340.py``,
  as an upper-bound stand-in for one adaptor signature in the
  prototype.  The production path is Rust ``sign_guard_adaptor``;
  its per-signature time is not measured by this script and no
  number here should be read as a Rust number.
"""

from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / "satd-oracle"))

import bip340  # noqa: E402
import combined_coverage as cc  # noqa: E402


def synthetic_bundle():
    entries = []
    for subset, index in cc.expected_entries():
        seed = f"{subset}:{index}".encode()
        point = b"\x02" + hashlib.sha256(b"point" + seed).digest()
        sigs = tuple(
            hashlib.sha512(b"sig" + seed + bytes([g])).digest() + b"\x00"
            for g in range(1, 6))
        entries.append(cc.BundleEntry(subset, index, point,
                                      (1, 2, 3, 4, 5), sigs))
    return entries


def main():
    for plan in cc.alternatives():
        published = (plan.adaptor_points * cc.ADAPTOR_POINT_BYTES
                     + plan.guard_signatures * cc.ADAPTOR_SIG_BYTES)
        print(f"{plan.name}\n"
              f"  grids={plan.grids} points={plan.adaptor_points} "
              f"guard_sigs={plan.guard_signatures} "
              f"nonce_pairs={plan.nonce_commitment_pairs} "
              f"cet_txs={plan.distinct_cet_transactions} "
              f"failures={plan.failures_tolerated}\n"
              f"  raw_setup_bytes={plan.raw_bytes} "
              f"raw_published_bytes(points+sigs)={published}")
    start = time.perf_counter()
    bundle = synthetic_bundle()
    built = time.perf_counter() - start
    start = time.perf_counter()
    summary = cc.verify_bundle(bundle)
    verified = time.perf_counter() - start
    print(f"synthetic bundle: build {built:.3f}s, "
          f"verify_bundle {verified:.3f}s, summary={summary}")
    secret = hashlib.sha256(b"coverage-benchmark-test-key").digest()
    samples = 20
    start = time.process_time()  # CPU time: shared-CPU wall clock lies
    for i in range(samples):
        bip340.schnorr_sign(secret, hashlib.sha256(i.to_bytes(4, "big")).digest())
    per_sig = (time.process_time() - start) / samples
    chosen = cc.alternatives()[0]
    print(f"pure-Python BIP-340 sign: {per_sig * 1000:.1f} ms/signature "
          f"({samples} samples); at that rate the chosen plan's "
          f"{chosen.guard_signatures} guard signatures are "
          f"{per_sig * chosen.guard_signatures / 60:.1f} minutes of "
          f"single-core prototype signing, "
          f"{per_sig * chosen.guard_signatures / 5 / 60:.1f} minutes "
          f"per guard signing in parallel. Rust time not measured here.")


if __name__ == "__main__":
    main()

"""One whole announcement set through the provenance gate, measured.

The honest path the unit suite does not hide in itself (12,663 FROST
group-nonce and adaptor derivations in stdlib Python): seven signed
operator lists from the labelled trusted-dealer test fixture,
``verify_announcements`` whole, the derived pin accepted by
``guard_crypto.BundleCryptoVerifier`` (shape only here -- sighashes
are labelled digests, because signature verification of a whole
bundle is ``measure_guard_crypto.py``'s measurement, not repeated),
and a whole entry moved between subsets refused by that pin.  Times
are this machine's, wall and CPU, a prototype upper bound; the Rust
producer/verifier time remains unmeasured and unclaimed.

Run: ``python3 prototype/coverage/measure_announcement_provenance.py``
"""

import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / "tests")]

start_wall, start_cpu = time.time(), time.process_time()
import _announcement_fixture as fx  # noqa: E402
from _announcement_fixture import H, ap, cc  # noqa: E402
import guard_crypto as gc  # noqa: E402

fixture = (time.time() - start_wall, time.process_time() - start_cpu)

start_wall, start_cpu = time.time(), time.process_time()
verified = ap.verify_announcements(fx.ANNOUNCEMENTS, fx.PINS, now=fx.NOW)
gate = (time.time() - start_wall, time.process_time() - start_cpu)

points = verified.announced_points
assert set(points) == set(cc.expected_entries())
assert len(set(points.values())) == 12_663
assert verified.summary["nonce_pairs"] == 63_315
assert verified.summary["commitment_points"] == 126_630

# The pin guard_crypto required, consumed by guard_crypto itself.
guard_keys = tuple(fx.IDENTITY[op] for op in cc.OPERATORS)  # shape only
verifier = gc.BundleCryptoVerifier(
    guard_keys,
    {o.index: H("labelled-sighash", o.index) for o in cc.outcomes()},
    points)
a, b = cc.signer_subsets()[0], cc.signer_subsets()[-1]
moved = cc.BundleEntry(a, 151, points[(b, 151)], (1, 2, 3, 4, 5),
                       (b"\x02" + b"\x00" * 64,) * 5)
try:
    verifier.verify_entry(moved)
    raise AssertionError("a point moved between subsets was accepted")
except gc.GuardCryptoError as exc:
    assert "not the announced one" in str(exc)

print(f"fixture (dealer groups, 126,630 points, 7 signatures): "
      f"{fixture[0]:.1f}s wall, {fixture[1]:.1f}s CPU")
print(f"verify_announcements whole (7 lists, 63,315 pairs, "
      f"12,663 derivations): {gate[0]:.1f}s wall, {gate[1]:.1f}s CPU "
      f"({gate[1] / 12_663 * 1000:.1f} ms CPU per point)")
print(f"summary: {verified.summary}")
print("pin accepted by BundleCryptoVerifier; subset-moved point refused")

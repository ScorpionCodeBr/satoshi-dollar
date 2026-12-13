#!/usr/bin/env python3
"""SATD Phase 1 oracle service CLI (PHASE1_PLAN.md WP3).

Usage (run from prototype/satd-oracle/):
  python3 attest.py keygen
      Generate the single-oracle test key. The secret is stored OUTSIDE
      the repo at ~/.config/satd-oracle/oracle_key.json (mode 0600) and
      is never committed. Test key only; the oracle never holds funds.
  python3 attest.py sample
      Fetch the live spot median from the four sources and append one
      sample to samples.jsonl (the steady-state TWAP input).
  python3 attest.py bootstrap [--minutes 60]
      Rebuild the last hour of per-minute median samples from public
      1-minute candle closes (Kraken, Coinbase, Bitstamp; Binance is
      region-blocked). Use only until the live sampler has run an hour.
  python3 attest.py attest --vault-id HEX --p0-cents N [--type settlement]
      Compute the 1-hour TWAP (and the 15-minute TWAP, spec section
      11.6 candidate (a)) from samples.jsonl, refuse to sign a price
      outside the vault range, sign the attestation, verify it with the
      independent verifier, and write attestation + evidence to runs/.
  python3 attest.py verify --file attestation.json --oracle-pubkey HEX --p0-cents N
      Run the four section 5.3 verification checks on an attestation.

Signet only. No mainnet, no token, no real funds.
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import oracle  # noqa: E402
from bip340 import pubkey_from_secret  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES_FILE = os.path.join(HERE, "samples.jsonl")
RUNS_DIR = os.path.join(HERE, "runs")
KEY_FILE = os.path.expanduser("~/.config/satd-oracle/oracle_key.json")


def _load_key():
    if not os.path.exists(KEY_FILE):
        sys.exit("no oracle key: run `python3 attest.py keygen` first")
    with open(KEY_FILE) as f:
        data = json.load(f)
    return bytes.fromhex(data["secret_hex"])


def _load_samples():
    samples = []
    if os.path.exists(SAMPLES_FILE):
        with open(SAMPLES_FILE) as f:
            for line in f:
                line = line.strip()
                if line:
                    row = json.loads(line)
                    samples.append((int(row["ts"]), float(row["median_usd"])))
    return sorted(samples)


def cmd_keygen(_args):
    secret = os.urandom(32)
    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    with open(KEY_FILE, "w") as f:
        json.dump({"secret_hex": secret.hex()}, f)
    os.chmod(KEY_FILE, 0o600)
    pub = pubkey_from_secret(secret)
    print(f"oracle public key: {pub.hex()}")
    print(f"oracle_set_id:     {oracle.oracle_set_id(pub).hex()}")
    print(f"secret stored at {KEY_FILE} (mode 0600, outside the repo; test key only)")


def cmd_sample(_args):
    prices, errors = oracle.fetch_spot_all()
    for source, err in errors.items():
        print(f"  source {source} missing: {err}")
    if len(prices) < oracle.MIN_SOURCES:
        sys.exit(f"only {len(prices)} sources answered, need at least 3")
    price, kept, discarded, fallback = oracle.attested_median(prices)
    now = int(time.time())
    row = {
        "ts": now,
        "median_usd": price,
        "sources": {s: prices[s] for s in kept},
        "discarded": discarded,
        "fallback": fallback,
    }
    with open(SAMPLES_FILE, "a") as f:
        f.write(json.dumps(row) + "\n")
    print(f"sample ts={now} median=${price:,.2f} kept={kept} "
          f"discarded={discarded} fallback={fallback}")


def cmd_bootstrap(args):
    # Fetch extra history: candle feeds rarely line up at the edges
    # (one source lags a few minutes), so the service takes the latest
    # fully covered 60-minute window instead of assuming the newest
    # candle completes the hour.
    samples, evidence = oracle.fetch_minute_medians(args.minutes + 30)
    found = oracle.latest_full_window(samples)
    if found is None:
        sys.exit(f"no fully covered 60-minute window in {len(samples)} medians")
    start, end, window = found
    with open(SAMPLES_FILE, "w") as f:
        for ts, price in window:
            row = {"ts": ts, "median_usd": price, "source": "candle-bootstrap"}
            f.write(json.dumps(row) + "\n")
    skipped = [e for e in evidence if e.get("skipped")]
    print(f"bootstrapped {len(window)} per-minute medians "
          f"({start}..{end}), {len(skipped)} minutes skipped in the fetch")
    print(f"first ${window[0][1]:,.2f} last ${window[-1][1]:,.2f}")
    print(f"wrote {SAMPLES_FILE}")


def cmd_attest(args):
    secret = _load_key()
    pub = pubkey_from_secret(secret)
    samples = _load_samples()
    if not samples:
        sys.exit("no samples: run `sample` or `bootstrap` first")
    end = samples[-1][0]
    start = end - oracle.TWAP_WINDOW_SECONDS
    if samples[0][0] > start:
        sys.exit(f"samples start at {samples[0][0]}, window needs {start}")
    twap_1h = oracle.twap(samples, start, end)
    twap_15m = oracle.twap(samples, end - 900, end)
    price_cents = oracle.round_to_cents(twap_1h)
    p0_cents = args.p0_cents
    if args.type == "default":
        # WP6: a default attestation must attest a gap price below the
        # floor; it authorizes the fund draw, never a CET (spec s.7).
        if not (0 < price_cents < p0_cents // 2):
            sys.exit(
                f"REFUSE TO SIGN: default price ${price_cents / 100:,.2f} "
                f"is not below the vault floor ${p0_cents / 200:,.2f}"
            )
    elif not (p0_cents // 2 <= price_cents <= 2 * p0_cents):
        sys.exit(
            f"REFUSE TO SIGN: attested price ${price_cents / 100:,.2f} is outside "
            f"the vault range [${p0_cents / 200:,.2f}, ${p0_cents / 50:,.2f}]"
        )
    attestation = oracle.build_attestation(
        oracle_secret=secret,
        oracle_set_id_hex=oracle.oracle_set_id(pub).hex(),
        vault_id_hex=args.vault_id,
        attestation_type=args.type,
        price_cents=price_cents,
        twap_start=start,
        twap_end=end,
        sources=["coinbase", "kraken", "bitstamp"],
    )
    failures = oracle.verify_attestation(attestation, pub, p0_cents)
    if failures:
        sys.exit(f"self-verification FAILED: {failures}")
    # Circuit breaker, reading (b) hour-over-hour (RUNBOOK.md section 3).
    prev_start = start - oracle.TWAP_WINDOW_SECONDS
    breaker = None
    if samples[0][0] <= prev_start:
        prev_twap = oracle.twap(samples, prev_start, start)
        breaker = oracle.breaker_reading(prev_twap, twap_1h, samples[0][1])
    os.makedirs(RUNS_DIR, exist_ok=True)
    stamp = time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime(end))
    evidence = {
        "attestation": attestation,
        "oracle_pubkey": pub.hex(),
        "twap_1h_usd": twap_1h,
        "twap_15m_usd": twap_15m,
        "price_usd_cents": price_cents,
        "p0_usd_cents": p0_cents,
        "samples_used": len([s for s in samples if start <= s[0] <= end]),
        "window": {"start": start, "end": end},
        "breaker": breaker,
        "note": "15-minute TWAP is logged for the Phase 2 staleness "
                "decision (spec section 11.6 candidate (a)); it is not "
                "used for settlement in Phase 1.",
    }
    path = os.path.join(RUNS_DIR, f"attestation-{stamp}.json")
    with open(path, "w") as f:
        json.dump(evidence, f, indent=2, sort_keys=True)
    print(f"attested TWAP (1h):  ${twap_1h:,.2f}")
    print(f"attested TWAP (15m): ${twap_15m:,.2f} (logged only, not for settlement)")
    print(f"price: ${price_cents / 100:,.2f}  vault P0: ${p0_cents / 100:,.2f}")
    print(f"breaker (hour-over-hour): {breaker}")
    print("self-verification: all four section 5.3 checks pass")
    print(f"wrote {path}")


def cmd_verify(args):
    with open(args.file) as f:
        data = json.load(f)
    attestation = data.get("attestation", data)
    pub = bytes.fromhex(args.oracle_pubkey)
    failures = oracle.verify_attestation(attestation, pub, args.p0_cents)
    if failures:
        print("INVALID:")
        for failure in failures:
            print(f"  - {failure}")
        sys.exit(1)
    print("VALID: all four section 5.3 checks pass")


def main():
    parser = argparse.ArgumentParser(description="SATD Phase 1 oracle service")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen")
    sub.add_parser("sample")
    boot = sub.add_parser("bootstrap")
    boot.add_argument("--minutes", type=int, default=60)
    att = sub.add_parser("attest")
    att.add_argument("--vault-id", required=True)
    att.add_argument("--p0-cents", type=int, required=True)
    att.add_argument("--type", default="settlement",
                     choices=oracle.ATTESTATION_TYPES)
    ver = sub.add_parser("verify")
    ver.add_argument("--file", required=True)
    ver.add_argument("--oracle-pubkey", required=True)
    ver.add_argument("--p0-cents", type=int, required=True)
    args = parser.parse_args()
    {"keygen": cmd_keygen, "sample": cmd_sample, "bootstrap": cmd_bootstrap,
     "attest": cmd_attest, "verify": cmd_verify}[args.cmd](args)


if __name__ == "__main__":
    main()

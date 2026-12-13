#!/usr/bin/env python3
"""SATD Phase 1 oracle service CLI (PHASE1_PLAN.md WP3).

Usage (run from prototype/satd-oracle/):
  python3 attest.py keygen
      Generate the single-oracle test key, once. The secret is stored
      OUTSIDE the repo at ~/.config/satd-oracle/oracle_key.json (mode
      0600) and is never committed. A second run is refused, never an
      overwrite: vaults pin this key and announcements are made under
      it, so replacing it would orphan every pre-signed CET. Test key
      only; the oracle never holds funds.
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
  python3 attest.py announce --vault-id HEX
      Announce the DLC event nonce point R for one vault (spec
      section 4.2), BEFORE funding: the parties adaptor-sign every
      CET under T(m) = R + e(m)*P derived from this announcement.
      The nonce secret stays outside the repo
      (~/.config/satd-oracle/events/, mode 0600), one event per
      vault; announcing twice for the same vault is refused.
  python3 attest.py attest-outcome --vault-id HEX --p0-cents N [--price-cents N]
      Attest the outcome for the 1-hour TWAP price (or, with
      --price-cents, a crafted rehearsal price, labelled as such):
      sign the nearest CET step's outcome message with the
      announced nonce. The signature scalar adapts exactly that
      step's CET. The event is burned before the signature is
      released — a second outcome under one nonce would leak the
      oracle secret, so it is refused, always.
  python3 attest.py verify-outcome --file outcome.json \
      --announcement announcement.json --p0-cents N
      Check an outcome attestation against its announcement:
      matching vault/key/nonce, nearest step, valid BIP340
      signature, and s*G == T(m).

Signet only. No mainnet, no token, no real funds.
"""
import argparse
import json
import math
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import oracle  # noqa: E402
from bip340 import pubkey_from_secret  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES_FILE = os.path.join(HERE, "samples.jsonl")
RUNS_DIR = os.environ.get("SATD_ORACLE_RUNS_DIR", os.path.join(HERE, "runs"))
KEY_FILE = os.path.expanduser("~/.config/satd-oracle/oracle_key.json")
EVENTS_DIR = os.path.expanduser("~/.config/satd-oracle/events")


def _load_key():
    """The oracle secret, exactly as `keygen` wrote it or refused.

    Premise check 2026-12-13: the loader trusted the file — a
    duplicate `secret_hex` key loaded last-wins, extra fields
    passed, and a malformed file crashed with a traceback instead
    of a refusal. A signing key is never coerced or guessed: one
    JSON object, exactly the `secret_hex` field, 64 hex digits,
    in secp256k1 range. The refusal never echoes the secret."""
    if not os.path.lexists(KEY_FILE):
        sys.exit("no oracle key: run `python3 attest.py keygen` first")
    try:
        with open(KEY_FILE) as f:
            data = json.load(
                f, object_pairs_hook=_strict_json_object,
                parse_constant=_reject_json_constant)
    except (OSError, ValueError) as exc:
        sys.exit(f"REFUSE TO SIGN: cannot read oracle key file "
                 f"{KEY_FILE}: {exc}")
    if not isinstance(data, dict) or set(data) != {"secret_hex"}:
        sys.exit("REFUSE TO SIGN: oracle key file is not exactly "
                 "the {\"secret_hex\": ...} object keygen writes")
    secret_hex = data["secret_hex"]
    if not isinstance(secret_hex, str) or len(secret_hex) != 64 \
            or any(c not in "0123456789abcdefABCDEF"
                   for c in secret_hex):
        sys.exit("REFUSE TO SIGN: oracle secret_hex is not 64 hex "
                 "digits (a 32-byte secret)")
    secret = bytes.fromhex(secret_hex)
    try:
        pubkey_from_secret(secret)
    except ValueError:
        sys.exit("REFUSE TO SIGN: oracle secret is out of "
                 "secp256k1 range")
    return secret


def _reject_json_constant(name):
    raise ValueError(f"non-finite JSON constant {name}")


def _strict_json_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _load_samples():
    """Samples from samples.jsonl, exactly as written or refused.

    Premise check 2026-12-13: the loader coerced whatever it read
    — `int()` turned a bool timestamp into 1 and truncated a
    float one, `float()` accepted a string price, the JSON
    parser accepted NaN and kept the last of duplicated keys,
    and a repeated timestamp carried two prices into the TWAP
    (one appended row moved a flat $90,000 hour to $90,750).
    A signing input is never coerced: each row is one JSON
    object with an integer `ts` and a finite positive numeric
    `median_usd`, and no timestamp repeats."""
    samples = []
    seen = set()
    if os.path.exists(SAMPLES_FILE):
        with open(SAMPLES_FILE) as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(
                        line,
                        object_pairs_hook=_strict_json_object,
                        parse_constant=_reject_json_constant)
                except ValueError as exc:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: {exc}")
                if not isinstance(row, dict):
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: sample row is not a JSON object")
                ts = row.get("ts")
                price = row.get("median_usd")
                if isinstance(ts, bool) or not isinstance(ts, int) \
                        or ts < 0:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: ts {ts!r} is not a non-negative "
                        "integer timestamp")
                if isinstance(price, bool) \
                        or not isinstance(price, (int, float)) \
                        or not math.isfinite(price) or price <= 0:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: median_usd {price!r} is not a "
                        "finite positive USD price")
                if ts in seen:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: duplicate sample timestamp {ts}")
                seen.add(ts)
                samples.append((ts, float(price)))
    return sorted(samples)


def cmd_keygen(_args):
    # Premise check 2026-12-13: the runbooks say keygen runs once,
    # but nothing enforced it — a second run silently replaced the
    # oracle key, orphaning every vault that pinned the old key
    # and every announcement made under it (their CETs can then
    # never adapt; collateral waits for the refund locktime).
    # Like `announce`, keygen refuses when its record exists, even
    # a malformed one: destroying a key file is an operator
    # decision made by hand, never a side effect of a re-run.
    if os.path.lexists(KEY_FILE):
        sys.exit(
            "REFUSE TO GENERATE: an oracle key already exists at "
            f"{KEY_FILE}. Vaults pin this key and announcements "
            "are made under it; replacing it would orphan their "
            "pre-signed CETs. Move the file aside by hand only if "
            "no vault or announcement depends on it.")
    # Draw until in range and derive the public key BEFORE
    # writing, so the file can never hold an unusable secret.
    while True:
        secret = os.urandom(32)
        try:
            pub = pubkey_from_secret(secret)
            break
        except ValueError:
            continue
    key_dir = os.path.dirname(KEY_FILE)
    os.makedirs(key_dir, exist_ok=True)
    os.chmod(key_dir, 0o700)
    try:
        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                     0o600)
    except FileExistsError:
        sys.exit(
            "REFUSE TO GENERATE: an oracle key already exists at "
            f"{KEY_FILE} (created concurrently); it was not "
            "overwritten.")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({"secret_hex": secret.hex()}, f)
            f.flush()
            os.fsync(f.fileno())
    except OSError as exc:
        # Never leave a partial key file behind to block keygen
        # forever; the file we just created exclusively is ours.
        try:
            os.unlink(KEY_FILE)
        except OSError:
            pass
        sys.exit(f"cannot write oracle key file {KEY_FILE}: {exc}")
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
    try:
        oracle.require_twap_density(samples, start, end)
    except ValueError as exc:
        sys.exit(f"REFUSE TO SIGN: {exc}")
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


def _event_path(vault_id_hex):
    if len(vault_id_hex) != 64:
        sys.exit("vault-id must be 32-byte hex")
    try:
        bytes.fromhex(vault_id_hex)
    except ValueError:
        sys.exit("vault-id must be 32-byte hex")
    return os.path.join(EVENTS_DIR, f"{vault_id_hex.lower()}.json")


def _write_event(path, state):
    os.makedirs(EVENTS_DIR, exist_ok=True)
    os.chmod(EVENTS_DIR, 0o700)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def cmd_announce(args):
    secret = _load_key()
    vault_id = bytes.fromhex(args.vault_id)
    path = _event_path(args.vault_id)
    if os.path.exists(path):
        sys.exit(
            "REFUSE TO ANNOUNCE: an event already exists for this vault. "
            "CETs may already be adaptor-signed under its nonce point; "
            "a second announcement would orphan them."
        )
    while True:
        nonce_secret = os.urandom(32)
        try:
            announcement = oracle.announce_event(secret, vault_id, nonce_secret)
            break
        except ValueError:
            continue  # out-of-range nonce secret; draw again
    # State first, announcement second: never publish an R whose
    # nonce secret was not durably stored.
    _write_event(path, {
        "announcement": announcement,
        "nonce_secret_hex": nonce_secret.hex(),
        "status": "announced",
    })
    os.makedirs(RUNS_DIR, exist_ok=True)
    out = os.path.join(RUNS_DIR, f"announcement-{args.vault_id.lower()}.json")
    with open(out, "w") as f:
        json.dump(announcement, f, indent=2, sort_keys=True)
    print(json.dumps(announcement, indent=2, sort_keys=True))
    print(f"nonce secret stored at {path} (mode 0600, outside the repo)")
    print(f"announcement written to {out}")
    print("announce BEFORE funding; attest at most one outcome with it")


def cmd_attest_outcome(args):
    secret = _load_key()
    vault_id = bytes.fromhex(args.vault_id)
    path = _event_path(args.vault_id)
    if not os.path.exists(path):
        sys.exit("no announced event for this vault: run `announce` first")
    with open(path) as f:
        state = json.load(f)
    if state.get("status") != "announced":
        sys.exit(
            "REFUSE TO ATTEST: this event was already attested. A second "
            "outcome under one nonce leaks the oracle secret."
        )
    announcement = state["announcement"]
    if announcement["oracle_pubkey"] != pubkey_from_secret(secret).hex():
        sys.exit("announced oracle key does not match the loaded oracle key")
    price_attestation = None
    if args.price_cents is not None:
        price_cents = args.price_cents
        price_source = "crafted-rehearsal (no TWAP evidence; WP5/WP6 drills only)"
    else:
        samples = _load_samples()
        if not samples:
            sys.exit("no samples: run `sample` or `bootstrap` first")
        end = samples[-1][0]
        start = end - oracle.TWAP_WINDOW_SECONDS
        if samples[0][0] > start:
            sys.exit(f"samples start at {samples[0][0]}, window needs {start}")
        try:
            oracle.require_twap_density(samples, start, end)
        except ValueError as exc:
            sys.exit(f"REFUSE TO ATTEST: {exc}")
        twap_1h = oracle.twap(samples, start, end)
        price_cents = oracle.round_to_cents(twap_1h)
        price_source = "1-hour TWAP from samples.jsonl"
        price_attestation = oracle.build_attestation(
            oracle_secret=secret,
            oracle_set_id_hex=oracle.oracle_set_id(
                pubkey_from_secret(secret)).hex(),
            vault_id_hex=args.vault_id.lower(),
            attestation_type="settlement",
            price_cents=price_cents,
            twap_start=start,
            twap_end=end,
            sources=["coinbase", "kraken", "bitstamp"],
        )
        failures = oracle.verify_attestation(
            price_attestation, pubkey_from_secret(secret), args.p0_cents)
        if failures:
            sys.exit(f"price attestation self-verification FAILED: {failures}")
    try:
        outcome = oracle.attest_outcome(
            oracle_secret=secret,
            nonce_secret=bytes.fromhex(state["nonce_secret_hex"]),
            vault_id_bytes=vault_id,
            price_cents=price_cents,
            p0_cents=args.p0_cents,
        )
    except ValueError as exc:
        sys.exit(f"REFUSE TO ATTEST: {exc}")
    failures = oracle.verify_outcome_attestation(
        outcome, announcement, args.p0_cents)
    if failures:
        sys.exit(f"outcome self-verification FAILED: {failures}")
    # Burn the event BEFORE releasing the signature. If the process
    # dies after this point the vault cannot settle under this
    # announcement — fail closed. The alternative (release first,
    # record later) risks a second outcome under one nonce, which
    # leaks the oracle secret; that failure is unrecoverable.
    state["status"] = "attested"
    state["attested_cet_step"] = outcome["cet_step"]
    state["attested_price_usd_cents"] = price_cents
    _write_event(path, state)
    evidence = {
        "announcement": announcement,
        "outcome_attestation": outcome,
        "price_attestation": price_attestation,
        "price_source": price_source,
        "note": "The outcome signature scalar adapts exactly the "
                "cet_step CET; the oracle secret is not revealed. "
                "This event nonce is burned and must never attest again.",
    }
    os.makedirs(RUNS_DIR, exist_ok=True)
    stamp = time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime())
    out = os.path.join(
        RUNS_DIR, f"outcome-{args.vault_id.lower()[:16]}-{stamp}.json")
    with open(out, "w") as f:
        json.dump(evidence, f, indent=2, sort_keys=True)
    print(f"attested price: ${price_cents / 100:,.2f} ({price_source})")
    print(f"CET step {outcome['cet_step']} "
          f"({outcome['price_bps']} bps, grid "
          f"${outcome['grid_price_usd_cents'] / 100:,.2f})")
    print(f"signature: {outcome['signature']}")
    print("self-verification: outcome adapts exactly this step (s*G == T(m))")
    print(f"event burned; evidence written to {out}")


def cmd_verify_outcome(args):
    with open(args.file) as f:
        data = json.load(f)
    outcome = data.get("outcome_attestation", data) \
        if isinstance(data, dict) else data
    with open(args.announcement) as f:
        announcement = json.load(f)
    announcement = announcement.get("announcement", announcement) \
        if isinstance(announcement, dict) else announcement
    failures = oracle.verify_outcome_attestation(
        outcome, announcement, args.p0_cents)
    if failures:
        print("INVALID:")
        for failure in failures:
            print(f"  - {failure}")
        sys.exit(1)
    print("VALID: outcome attestation adapts exactly its CET step")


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
    ann = sub.add_parser("announce")
    ann.add_argument("--vault-id", required=True)
    out = sub.add_parser("attest-outcome")
    out.add_argument("--vault-id", required=True)
    out.add_argument("--p0-cents", type=int, required=True)
    out.add_argument("--price-cents", type=int, default=None,
                     help="crafted rehearsal price (labelled as such)")
    vout = sub.add_parser("verify-outcome")
    vout.add_argument("--file", required=True)
    vout.add_argument("--announcement", required=True)
    vout.add_argument("--p0-cents", type=int, required=True)
    args = parser.parse_args()
    {"keygen": cmd_keygen, "sample": cmd_sample, "bootstrap": cmd_bootstrap,
     "attest": cmd_attest, "verify": cmd_verify, "announce": cmd_announce,
     "attest-outcome": cmd_attest_outcome,
     "verify-outcome": cmd_verify_outcome}[args.cmd](args)


if __name__ == "__main__":
    main()

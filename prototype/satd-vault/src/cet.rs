//! CET payout grid (spec section 4.2, PHASE1_PLAN.md WP2 step 3 — math only).
//!
//! 301 CETs at 0.5% steps across `[0.5x, 2.0x]` of `P0`. Step `i`
//! (0..=300) sits at `P0 * (5000 + 50*i) / 10000` bps. The payout at
//! a step is the exact settlement split at that grid price:
//! user `M / P_i` BTC, HP the rest of the `2C` total, in integer
//! satoshis. Rounding is floor on the user's share (AUD-13: the same
//! floor that defines `C_sats`, so a CET payout and a re-locked
//! collateral at the same price are the same integer), clamped
//! to `[0, total]`; the HP takes the remainder, so `user + hp == total`
//! holds for every CET by construction.
//!
//! Adaptor signatures keyed to the oracle key are NOT in this module:
//! they need the library decision recorded in
//! `prototype/RUST_DLC_EVALUATION.md` (WP2 step 3, second half).

use crate::terms::{VaultTerms, RANGE_MIN_BPS};

/// Number of CETs: `(20000 - 5000) / 50 + 1`.
pub const CET_COUNT: usize = 301;
/// Grid step: 50 bps = 0.5%.
pub const CET_STEP_BPS: u32 = 50;

/// The payout split of one CET, in satoshis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CetPayout {
    /// Grid step index, 0 (floor, 0.5x) to 300 (cap, 2.0x).
    pub step: u32,
    /// Price at this step, in bps of `P0` (5000..=20000).
    pub price_bps: u32,
    /// Settlement price at this step, US cents per BTC.
    pub price_cents: u64,
    /// User's share, satoshis.
    pub user_sats: u64,
    /// Hedge provider's share, satoshis. `user_sats + hp_sats == 2C`.
    pub hp_sats: u64,
}

/// Settlement split at an arbitrary price, in integer satoshis.
///
/// `user = floor(M_cents * 1e8 / p1_cents)`, clamped to
/// `[0, total_sats]`; `hp = total_sats - user`. Matches `simulate.py`
/// `settle()` within 1 satoshi on every price in the range (verified
/// in the tests against the five section 8 rows).
///
/// Returns `None` at a zero price (premise check 2026-12-15): the
/// split there is undefined — `M / 0` — and the previous form
/// panicked on the division for a direct caller. A zero attested
/// price must never settle a CET; it is below the DLC floor, so
/// the gap-default path owns it, and silently returning the floor
/// split `(total, 0)` would make a buggy zero look like a valid
/// floor settlement. The Python mirror
/// (`prototype/cli/ledger.py::settle_sats`) refuses the same input.
pub fn settle_sats(terms: &VaultTerms, p1_cents: u64) -> Option<(u64, u64)> {
    if p1_cents == 0 {
        return None;
    }
    let total = terms.total_sats() as u128;
    // Floor of (M * 1e8) / P1, in u128 (no overflow: M is a u64, so
    // the numerator stays below 2^91). AUD-13: floor, not
    // round-half-up, because `C_sats` is a floor -- at $117,000 the
    // old CET paid 8,547,009 while the successor vault re-locked
    // C2 = 8,547,008, one satoshi created by rounding alone. The
    // sub-satoshi remainder is not swept anywhere: `hp = total -
    // user`, so it is HP money by subtraction, and the transaction
    // conserves strictly (user_out + hp_out + effective_fee == 2C).
    let num = terms.mint_cents as u128 * crate::terms::SATS_PER_BTC as u128;
    let user = num / p1_cents as u128;
    let user = user.min(total) as u64;
    Some((user, (total as u64) - user))
}

/// The payout of CET `step` (0..=300). Returns `None` outside the
/// grid, and for terms whose grid price is not a representable
/// price: a zero entry price (edited terms that skipped
/// `VaultTerms::validate`) puts step 0 at price 0, and an entry
/// price above `u64::MAX / 2` puts the cap step's price past
/// `u64` cents, where the previous `as u64` cast truncated it
/// into a plausible-looking wrong price (premise check
/// 2026-12-15). Valid terms never hit either: `validate` refuses
/// both entry prices, so a validated vault always has all 301.
pub fn cet_payout(terms: &VaultTerms, step: u32) -> Option<CetPayout> {
    if step as usize >= CET_COUNT {
        return None;
    }
    let price_bps = RANGE_MIN_BPS + step * CET_STEP_BPS;
    // Grid price, rounded to the nearest cent (exact for the canonical
    // $90,000 entry: P0_cents is a multiple of 10,000).
    let price_cents = (terms.p0_cents as u128 * price_bps as u128 + 5_000) / 10_000;
    let price_cents = u64::try_from(price_cents).ok()?;
    let (user_sats, hp_sats) = settle_sats(terms, price_cents)?;
    Some(CetPayout {
        step,
        price_bps,
        price_cents,
        user_sats,
        hp_sats,
    })
}

/// Whether `payout` is exactly the grid step of `terms` it claims
/// to be — step, price, and both shares re-derive from the terms.
/// `CetPayout`'s fields are public, so a payout received from a
/// counterparty can carry any split under any step label; every
/// CET signer and verification gate runs this before trusting it
/// (premise check 2026-12-15: the verify/complete gates already
/// did, the direct signers did not, so step 120's outcome point
/// over a floor split signed fine).
pub(crate) fn payout_is_grid_step(terms: &VaultTerms, payout: &CetPayout) -> bool {
    cet_payout(terms, payout.step) == Some(*payout)
}

/// All 301 CET payouts, in grid order.
pub fn all_cets(terms: &VaultTerms) -> Vec<CetPayout> {
    (0..CET_COUNT as u32)
        .filter_map(|step| cet_payout(terms, step))
        .collect()
}


/// The 301 core grid prices in bps of `P0` (5000..=20000, 50 bps).
pub fn core_grid_bps() -> Vec<u32> {
    (0..CET_COUNT as u32).map(|k| RANGE_MIN_BPS + k * CET_STEP_BPS).collect()
}

/// Index of the grid price nearest `p1_cents`, by exact integer
/// distance `|p1 * 10000 - P0 * bps(k)|` (AUD-12). Exact midpoint
/// ties go to the even index. `None` only for an empty grid or a
/// zero price. Shared by the core grid and the tailed v2 grid
/// (`crate::guarded`), so both select by one rule.
pub fn nearest_step(p0_cents: u64, p1_cents: u64, grid_bps: &[u32]) -> Option<usize> {
    if p0_cents == 0 || p1_cents == 0 || grid_bps.is_empty() {
        return None;
    }
    let target = p1_cents as i128 * 10_000;
    let mut best: Option<(i128, usize)> = None;
    for (k, bps) in grid_bps.iter().enumerate() {
        let dist = (target - p0_cents as i128 * *bps as i128).abs();
        match best {
            None => best = Some((dist, k)),
            Some((bd, bk)) if dist < bd || (dist == bd && k % 2 == 0 && bk % 2 == 1) => {
                best = Some((dist, k))
            }
            _ => {}
        }
    }
    best.map(|(_, k)| k)
}

/// The CET that settles a price: the nearest grid step, or `None` when
/// the price is outside `[0.5x, 2.0x]` of `P0` (spec section 4.2: no
/// CET exists outside the range; an attestation there is rejected).
pub fn cet_for_price(terms: &VaultTerms, p1_cents: u64) -> Option<CetPayout> {
    // A zero entry or settlement price has no CET. Without this,
    // edited terms with `p0_cents == 0` put both grid ends at 0, a
    // zero price passed the range check below, and the bps
    // division by `p0_cents` panicked (premise check 2026-12-15).
    if terms.p0_cents == 0 || p1_cents == 0 {
        return None;
    }
    // Reject prices strictly outside the grid's own end prices: the
    // floor CET sits at exactly 0.5x and the cap CET at exactly 2.0x,
    // so a price one cent below the floor (or above the cap) has no CET
    // even though it rounds to the boundary step in bps. An
    // unrepresentable grid end (entry price past `u64::MAX / 2` in
    // edited terms) likewise has no CET here rather than a
    // truncated one.
    let floor = cet_payout(terms, 0)?.price_cents;
    let cap = cet_payout(terms, CET_COUNT as u32 - 1)?.price_cents;
    if p1_cents < floor || p1_cents > cap {
        return None;
    }
    // AUD-12: ONE exact comparison, no price -> bps -> step double
    // rounding (the old form moved the step-101 boundary at
    // P0 = $90,000 from $90,225.00 down to $90,220.50, a systematic
    // half-bp bias). Step k sits at the exact rational price
    // P0 * (5000 + 50k) / 10000; comparing p1 * 10000 against
    // P0 * bps(k) is exact integer arithmetic in u128. The nearest
    // step wins; an exact midpoint tie goes to the EVEN step index
    // (round-half-to-even, so ties carry no signed bias). This is
    // the rule every other implementation must match bit for bit.
    let step = nearest_step(terms.p0_cents, p1_cents, &core_grid_bps())?;
    cet_payout(terms, step as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terms::tests::canonical_terms;

    /// The five section 8 settlement rows, as integer satoshis, computed
    /// from `simulate.py` floats and checked to be within 1 satoshi:
    /// (P1, user_sats, hp_sats).
    const SECTION_8_ROWS: [(u64, u64, u64); 5] = [
        (8_100_000, 12_345_679, 9_876_543), // -10% -> 0.123457 / 0.098765 BTC
        (9_900_000, 10_101_010, 12_121_212), // +10% -> 0.101010 / 0.121212 BTC
        (4_500_000, 22_222_222, 0),         // -50% floor -> 0.222222 / 0.000000
        (18_000_000, 5_555_555, 16_666_667), // +100% cap -> 0.055556 / 0.166667
        (11_700_000, 8_547_008, 13_675_214), // +30% -> 0.085470 / 0.136752
    ];

    #[test]
    fn section_8_rows_reproduce_within_one_satoshi() {
        let t = canonical_terms();
        for (p1, user, hp) in SECTION_8_ROWS {
            let (u, h) = settle_sats(&t, p1).expect("nonzero price settles");
            assert_eq!((u, h), (user, hp), "P1 = {p1}");
            // Cross-check against the float reference: floor is within
            // 1 sat below it (AUD-13).
            let float_user = 10_000f64 / (p1 as f64 / 100.0) * 1e8;
            let float_hp = 2.0 * 10_000f64 / 90_000.0 * 1e8 - float_user;
            assert!(
                (u as f64 - float_user).abs() < 1.0,
                "user diff at P1={p1}: {} vs {float_user}",
                u as f64 - float_user
            );
            assert!(
                (h as f64 - float_hp).abs() < 1.0,
                "hp diff at P1={p1}: {} vs {float_hp}",
                h as f64 - float_hp
            );
        }
    }

    #[test]
    fn section_8_rows_match_the_plan_display() {
        // The plan states the rows to 6 decimal places of BTC; the integer
        // values above must round to exactly those displays.
        let t = canonical_terms();
        let displays = ["0.123457", "0.101010", "0.222222", "0.055556", "0.085470"];
        for ((p1, _, _), display) in SECTION_8_ROWS.iter().zip(displays) {
            let (u, _) = settle_sats(&t, *p1).expect("nonzero price settles");
            assert_eq!(format!("{:.6}", u as f64 / 1e8), display, "P1 = {p1}");
        }
    }

    #[test]
    fn all_301_cets_conserve_and_monotone() {
        let t = canonical_terms();
        let cets = all_cets(&t);
        assert_eq!(cets.len(), CET_COUNT);
        let mut prev_user = u64::MAX;
        for c in &cets {
            assert_eq!(c.user_sats + c.hp_sats, t.total_sats());
            // Higher price -> user gets less (M / P falls).
            assert!(c.user_sats <= prev_user, "step {}", c.step);
            prev_user = c.user_sats;
        }
        // Floor step: the user takes everything, the HP nothing.
        assert_eq!(cets[0].price_bps, 5_000);
        assert_eq!((cets[0].user_sats, cets[0].hp_sats), (22_222_222, 0));
        // Cap step: user M / 2P0, HP the rest.
        assert_eq!(cets[300].price_bps, 20_000);
        assert_eq!(
            (cets[300].user_sats, cets[300].hp_sats),
            (5_555_555, 16_666_667)
        );
        // Peg step (10000 bps, P1 = P0): each side takes its own collateral.
        assert_eq!(cets[100].price_bps, 10_000);
        assert_eq!(
            (cets[100].user_sats, cets[100].hp_sats),
            (11_111_111, 11_111_111)
        );
    }

    #[test]
    fn no_cet_exists_outside_the_range() {
        let t = canonical_terms();
        assert!(cet_payout(&t, 301).is_none());
        assert!(cet_payout(&t, u32::MAX).is_none());
        // Prices outside [0.5x, 2.0x] have no CET.
        assert!(cet_for_price(&t, 4_499_999).is_none()); // just below the floor
        assert!(cet_for_price(&t, 18_000_001).is_none()); // just above the cap
        assert!(cet_for_price(&t, 4_500_000).is_some()); // exactly the floor
        assert!(cet_for_price(&t, 18_000_000).is_some()); // exactly the cap
    }

    #[test]
    fn degenerate_prices_have_no_split_and_no_cet() {
        // Premise check 2026-12-15: `settle_sats` at price 0
        // divided by zero, `cet_for_price` on edited terms with a
        // zero entry price divided by `p0_cents`, and an entry
        // price past `u64::MAX / 2` truncated the cap grid price
        // through the `as u64` cast into a wrong price. All three
        // now refuse instead of panicking or inventing a split.
        let t = canonical_terms();
        assert_eq!(settle_sats(&t, 0), None);
        assert_eq!(cet_for_price(&t, 0), None);
        // A one-cent price is below the floor but still splits:
        // the user is owed far more than the vault and clamps to
        // the whole total (the gap-default shortfall is the
        // ledger's accounting, not this split's).
        assert_eq!(settle_sats(&t, 1), Some((t.total_sats(), 0)));

        let mut zero_entry = t.clone();
        zero_entry.p0_cents = 0;
        assert_eq!(cet_payout(&zero_entry, 0), None);
        assert_eq!(cet_for_price(&zero_entry, 0), None);
        assert_eq!(cet_for_price(&zero_entry, 9_000_000), None);
        assert!(all_cets(&zero_entry).is_empty());

        // Entry price at the u64 ceiling: the floor grid price
        // (0.5x) is representable, the cap (2.0x) is not, so the
        // grid is incomplete and no price maps to a CET here.
        // `VaultTerms::validate` refuses such terms outright, so
        // a validated vault never reaches this.
        let mut huge_entry = t.clone();
        huge_entry.p0_cents = u64::MAX;
        assert!(cet_payout(&huge_entry, 0).is_some());
        assert_eq!(cet_payout(&huge_entry, CET_COUNT as u32 - 1), None);
        assert!(all_cets(&huge_entry).len() < CET_COUNT);
        assert_eq!(cet_for_price(&huge_entry, u64::MAX), None);
    }

    #[test]
    fn nearest_cet_is_within_half_a_step_of_the_price() {
        let t = canonical_terms();
        // Sweep prices across the range; the chosen CET's grid price must
        // be within half a step of the settlement price. The bound is
        // price-relative: half a step is 25 bps of P0, i.e. 0.25% * P0/P1
        // of the settlement price — 0.25% at the peg, 0.50% at the floor.
        // That reproduces the whitepaper section 5.5 worst case (0.50%
        // at the floor step) from the Rust side; the Python suite checks
        // the payout-side numbers in TestCETQuantization.
        let mut p1 = 4_500_000u64;
        while p1 <= 18_000_000 {
            let cet = cet_for_price(&t, p1).expect("in range");
            let err = (cet.price_cents as i128 - p1 as i128).abs() as f64 / p1 as f64;
            let bound = 0.0025 * t.p0_cents as f64 / p1 as f64 + 1e-9;
            assert!(err <= bound, "P1={p1}: grid error {err} > bound {bound}");
            p1 += 137_000; // odd stride so steps are hit off-grid
        }
        // $100,000 -> 111.11% of P0 -> nearest grid step 11100 bps (step 122).
        let cet = cet_for_price(&t, 10_000_000).expect("in range");
        assert_eq!(cet.price_bps, 11_100);
        assert_eq!(cet.step, 122);
    }
}

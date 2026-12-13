//! Bitcoin-family subsidies, excluding transaction fees. Amounts are in
//! satoshis, koinus or duffs. A scheduled subsidy need not have been claimed.
//!
//! See [Dogecoin Core](https://github.com/dogecoin/dogecoin/blob/master/src/dogecoin.cpp)
//! and [Dash Core](https://github.com/dashpay/dash/blob/master/src/validation.cpp)
//! for the rules that depend on earlier headers.

pub use crate::Error;

const COIN: u64 = 100_000_000;
const DOGE_FIXED: u64 = 145_000;
const DASH_INTERVAL: u64 = 210_240;
const DASH_V20: u64 = 1_987_776;

enum Schedule {
    Halving(u64),
    Doge,
    Dash,
    Zero,
}

fn schedule(network: &str) -> Result<Schedule, Error> {
    Ok(match network {
        "bitcoin" | "namecoin" | "bitcoin-cash" | "bitcoin-testnet" => Schedule::Halving(210_000),
        "bitcoin-regtest" => Schedule::Halving(150),
        "litecoin" => Schedule::Halving(840_000),
        "monacoin" => Schedule::Halving(1_051_200),
        "dogecoin" => Schedule::Doge,
        "dash" => Schedule::Dash,
        "electraproto" => Schedule::Zero,
        _ => return Err(Error::UnsupportedNetwork),
    })
}

/// Returns the scheduled block subsidy in the network's smallest unit.
///
/// - Dogecoin heights 1 through 144,999 give [`Error::MissingBlockContext`].
///   Use [`dogecoin_block_reward`] with the previous block hash.
/// - **Dash heights 1 through 1,987,775 give a lower bound** because
///   difficulty affected the subsidy. Use [`dash_block_reward`] with the
///   previous block's compact target for the actual schedule. The amount
///   here excludes the treasury reserve and includes the masternode share.
///
/// Height zero is the genesis coinbase amount, regardless of spendability.
pub fn block_reward(network: &str, block_height: u64) -> Result<u64, Error> {
    Ok(match schedule(network)? {
        Schedule::Halving(interval) => halving_reward(block_height / interval),
        Schedule::Doge => doge_fixed(block_height).ok_or(Error::MissingBlockContext)?,
        Schedule::Dash => {
            let base = match block_height {
                0 => 50,
                1..=5_465 => 1,
                5_466..=17_000 => 25,
                _ => 5,
            };
            dash_subsidy(block_height, base).regular
        }
        Schedule::Zero => 0,
    })
}

fn halving_reward(era: u64) -> u64 {
    if era >= 33 { 0 } else { (50 * COIN) >> era }
}

fn doge_fixed(height: u64) -> Option<u64> {
    match height {
        0 => Some(88 * COIN),
        1..DOGE_FIXED => None,
        DOGE_FIXED..600_000 => Some((500_000 * COIN) >> (height / 100_000)),
        _ => Some(10_000 * COIN),
    }
}

/// Returns the Dogecoin mainnet subsidy in koinus. Supply the previous
/// block hash in display order (most significant byte first). Only heights
/// 1 through 144,999 need it. Later blocks follow a fixed schedule.
pub fn dogecoin_block_reward(height: u64, previous_hash: &[u8; 32]) -> u64 {
    if let Some(reward) = doge_fixed(height) {
        return reward;
    }
    // Seven hex digits at offset seven in the displayed hash.
    let seed = u32::from_be_bytes(previous_hash[3..7].try_into().unwrap()) & 0x0fff_ffff;
    let range = (1_000_000 >> (height / 100_000)) - 1;
    // Core adds one to the draw from the inclusive range 1..=range.
    (2 + u64::from(doge_draw(seed, range))) * COIN
}

// The historical Boost mt19937 + uniform_int stream. Produce one word at
// a time, repeating only for a draw in the unused part of the last bucket.
// This generator is solely for reproducing the subsidy.
fn doge_draw(seed: u32, range: u32) -> u32 {
    let bucket = ((1u64 << 32) / u64::from(range)) as u32;
    let mut state = [0u32; 624];
    state[0] = seed;
    for i in 1..624 {
        let x = state[i - 1];
        state[i] = 1_812_433_253u32
            .wrapping_mul(x ^ (x >> 30))
            .wrapping_add(i as u32);
    }
    let mut i = 0;
    loop {
        let next = (i + 1) % 624;
        let pair = (state[i] & 0x8000_0000) | (state[next] & 0x7fff_ffff);
        let twist = if pair & 1 != 0 { 0x9908_b0df } else { 0 };
        state[i] = state[(i + 397) % 624] ^ (pair >> 1) ^ twist;
        let mut y = state[i];
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^= y >> 18;
        let draw = y / bucket;
        if draw < range {
            return draw;
        }
        i = next;
    }
}

/// Components of the Dash mainnet subsidy, in duffs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashSubsidy {
    /// Ordinary subsidy available to miners and masternodes, excluding fees.
    pub regular: u64,
    /// Amount reserved for the treasury. Actual superblock payouts vary.
    pub treasury: u64,
}

/// Returns the Dash mainnet subsidy for a given height and the previous
/// header's compact target (`nBits`). The caller supplies a validated
/// header. The target is ignored for genesis and from V20 (1,987,776).
pub fn dash_block_reward(height: u64, previous_bits: u32) -> Result<DashSubsidy, Error> {
    if height == 0 {
        return Ok(dash_subsidy(0, 50));
    }
    if height >= DASH_V20 {
        return Ok(dash_subsidy(height, 5));
    }
    let prev = height - 1;
    let mantissa = previous_bits & 0x00ff_ffff;
    if mantissa == 0 || mantissa & 0x0080_0000 != 0 {
        return Err(Error::InvalidData);
    }
    let mut difficulty = 65535.0 / f64::from(mantissa);
    // Early mainnet blocks ignored the exponent in the compact target.
    if prev > 4_500 {
        let exponent = previous_bits >> 24;
        for _ in exponent..29 {
            difficulty *= 256.0;
        }
        for _ in 29..exponent {
            difficulty /= 256.0;
        }
    }
    // Each historical formula truncates to whole DASH before applying
    // the annual reductions in duffs.
    let scaled = |n: f64, x: f64| (n / (x * x)) as u64;
    let base = if prev < 5_465 {
        scaled(1111.0, difficulty + 1.0).clamp(1, 500)
    } else if prev < 17_000 || (difficulty <= 75.0 && prev < 24_000) {
        scaled(11111.0, (difficulty + 51.0) / 6.0).clamp(25, 500)
    } else {
        scaled(2222222.0, (difficulty + 2600.0) / 9.0).clamp(5, 25)
    };
    Ok(dash_subsidy(height, base))
}

fn dash_subsidy(height: u64, base: u64) -> DashSubsidy {
    let prev = height.saturating_sub(1);
    let mut amount = base * COIN;
    for _ in 0..prev / DASH_INTERVAL {
        if amount < 14 {
            break;
        }
        amount -= amount / 14;
    }
    let treasury = if height >= DASH_V20 {
        amount / 5
    } else if prev > 328_008 {
        amount / 10
    } else {
        0
    };
    DashSubsidy {
        regular: amount - treasury,
        treasury,
    }
}

/// Sums scheduled subsidies from genesis through `block_height` inclusive.
/// Returns [`Error::MissingBlockContext`] for Dogecoin or Dash beyond
/// genesis, since their historical totals require prior block data. To
/// extend a known historical total, see [`reward_in_range`].
pub fn cumulative_reward(network: &str, block_height: u64) -> Result<u128, Error> {
    reward_in_range(network, 0, block_height)
}

/// Sums scheduled subsidies for `first..=last`, excluding fees and Dash
/// treasury reserves. Returns [`Error::MissingBlockContext`] if any block
/// requires a previous header. Reversed ranges give [`Error::InvalidData`].
///
/// For example, add the following to Dogecoin's historical total through
/// block 144,999 to obtain the scheduled total through block 200,000.
///
/// ```
/// let additional = outscript::reward_in_range("dogecoin", 145_000, 200_000)?;
/// assert_eq!(additional, (55_000 * 250_000 + 125_000u128) * 100_000_000);
/// # Ok::<(), outscript::Error>(())
/// ```
pub fn reward_in_range(network: &str, first: u64, last: u64) -> Result<u128, Error> {
    if first > last {
        return Err(Error::InvalidData);
    }
    let schedule = schedule(network)?;
    let mut height = first;
    let mut total = 0;
    loop {
        // Jump to the end of each constant interval. In particular, even
        // u64::MAX takes bounded time after the last change in a schedule.
        let (amount, end) = match schedule {
            Schedule::Halving(interval) => {
                let era = height / interval;
                let amount = halving_reward(era);
                if amount == 0 {
                    break;
                }
                (amount, (era + 1) * interval - 1)
            }
            Schedule::Doge => {
                let amount = doge_fixed(height).ok_or(Error::MissingBlockContext)?;
                let end = match height {
                    0 => 0,
                    1..600_000 => (height / 100_000 + 1) * 100_000 - 1,
                    _ => u64::MAX,
                };
                (amount, end)
            }
            Schedule::Dash if height == 0 => (50 * COIN, 0),
            Schedule::Dash if height < DASH_V20 => return Err(Error::MissingBlockContext),
            Schedule::Dash => {
                let subsidy = dash_subsidy(height, 5);
                let end = if subsidy.regular + subsidy.treasury < 14 {
                    u64::MAX
                } else {
                    ((height - 1) / DASH_INTERVAL + 1) * DASH_INTERVAL
                };
                (subsidy.regular, end)
            }
            Schedule::Zero => break,
        };
        // All rewards are below 2^47 and there are at most 2^64 blocks.
        let count = u128::from(end.min(last) - height) + 1;
        total += u128::from(amount) * count;
        if end >= last {
            break;
        }
        height = end + 1;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn halving_schedules() {
        for (network, interval) in [
            ("bitcoin", 210_000),
            ("bitcoin-testnet", 210_000),
            ("bitcoin-regtest", 150),
            ("namecoin", 210_000),
            ("bitcoin-cash", 210_000),
            ("litecoin", 840_000),
            ("monacoin", 1_051_200),
        ] {
            let mut total = 0;
            for i in 0..33 {
                let reward = (50 * COIN) >> i;
                let first = interval * i;
                let end = first + interval - 1;
                assert_eq!(block_reward(network, first), Ok(reward));
                assert_eq!(block_reward(network, end), Ok(reward));
                assert_eq!(
                    cumulative_reward(network, first),
                    Ok(total + u128::from(reward))
                );
                total += u128::from(reward) * u128::from(interval);
                assert_eq!(cumulative_reward(network, end), Ok(total));
            }
            assert_eq!(cumulative_reward(network, u64::MAX), Ok(total));
            assert_eq!(block_reward(network, u64::MAX), Ok(0));
        }
        assert_eq!(
            cumulative_reward("bitcoin", 210_000),
            Ok(10_500_025 * u128::from(COIN))
        );
        assert_eq!(
            reward_in_range("bitcoin", 209_999, 210_000),
            Ok(75 * u128::from(COIN))
        );
        assert_eq!(reward_in_range("bitcoin", 2, 1), Err(Error::InvalidData));
        assert_eq!(block_reward("electraproto", 1), Ok(0));
        assert_eq!(cumulative_reward("electraproto", u64::MAX), Ok(0));
        assert_eq!(block_reward("unknown", 0), Err(Error::UnsupportedNetwork));
        assert_eq!(
            cumulative_reward("unknown", 0),
            Err(Error::UnsupportedNetwork)
        );
    }

    #[test]
    fn dogecoin_historical() {
        // Dogecoin Core chainparams.cpp checkpoints, heights 0 and 104679.
        // Expected draws computed independently with Boost mt19937 + uniform_int.
        let mut hash = [0; 32];
        hex::decode_to_slice(
            "1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691",
            &mut hash,
        )
        .unwrap();
        assert_eq!(dogecoin_block_reward(1, &hash), 68_416 * COIN);
        hex::decode_to_slice(
            "35eb87ae90d44b98898fec8c39577b76cb1eb08e1261cfc10706c8ce9a1d01cf",
            &mut hash,
        )
        .unwrap();
        assert_eq!(dogecoin_block_reward(104_680, &hash), 359_294 * COIN);
        assert_eq!(dogecoin_block_reward(99_999, &[0; 32]), 548_939 * COIN);
        assert_eq!(dogecoin_block_reward(100_000, &[0; 32]), 274_438 * COIN);
        // Seed 16108 rejects the first word and exercises the next draw.
        assert_eq!(doge_draw(16108, 999_999) + 2, 779_350);
        for h in [1, 100_000, 144_999] {
            assert_eq!(block_reward("dogecoin", h), Err(Error::MissingBlockContext));
        }
    }

    #[test]
    fn dogecoin_fixed() {
        for (height, doge) in [
            (0, 88),
            (145_000, 250_000),
            (199_999, 250_000),
            (200_000, 125_000),
            (300_000, 62_500),
            (400_000, 31_250),
            (500_000, 15_625),
            (599_999, 15_625),
            (600_000, 10_000),
            (u64::MAX, 10_000),
        ] {
            assert_eq!(block_reward("dogecoin", height), Ok(doge * COIN));
            assert_eq!(dogecoin_block_reward(height, &[0; 32]), doge * COIN);
        }
        let each = u128::from(COIN);
        assert_eq!(cumulative_reward("dogecoin", 0), Ok(88 * each));
        assert_eq!(
            reward_in_range("dogecoin", 144_999, 145_000),
            Err(Error::MissingBlockContext)
        );
        assert_eq!(
            cumulative_reward("dogecoin", u64::MAX),
            Err(Error::MissingBlockContext)
        );
        let fixed = 55_000 * 250_000u128 + 100_000 * (125_000 + 62_500 + 31_250 + 15_625);
        let tail = (u128::from(u64::MAX) + 1 - 600_000) * 10_000;
        assert_eq!(
            reward_in_range("dogecoin", 145_000, u64::MAX),
            Ok((fixed + tail) * each)
        );
    }

    #[test]
    fn dash_difficulty_eras() {
        // Reference numbers evaluated with Dash Core's double-precision
        // formulas. The columns use previous header difficulty 1 and 256.
        for (height, low, high) in [
            (4_501, 277, 277),
            (4_502, 277, 1),
            (5_465, 277, 1),
            (5_466, 147, 25),
            (10_000, 147, 25),
            (17_000, 147, 25),
            (17_001, 147, 22),
            (24_000, 147, 22),
            (24_001, 25, 22),
        ] {
            for (bits, expected) in [(0x1d00ffff, low), (0x1c00ffff, high)] {
                let regular = expected * COIN;
                assert_eq!(
                    dash_block_reward(height, bits),
                    Ok(DashSubsidy {
                        regular,
                        treasury: 0
                    })
                );
                assert!(block_reward("dash", height).unwrap() <= regular);
            }
        }
        assert_eq!(block_reward("dash", 10_000), Ok(25 * COIN));
        assert_eq!(
            dash_block_reward(1, 0x1e0ffff0).unwrap().regular,
            500 * COIN
        );
        assert_eq!(dash_block_reward(10_000, 0), Err(Error::InvalidData));
    }

    #[test]
    fn dash_reductions_and_treasury() {
        for (height, regular, treasury) in [
            (0, 50 * COIN, 0),
            (210_240, 500_000_000, 0),
            (210_241, 464_285_715, 0),
            (328_009, 464_285_715, 0),
            (328_010, 417_857_144, 46_428_571),
            (420_481, 388_010_205, 43_112_245),
            (1_987_775, 230_967_232, 25_663_025),
            (1_987_776, 205_304_206, 51_326_051),
            (2_102_401, 190_639_620, 47_659_905),
            (u64::MAX, 11, 2),
        ] {
            assert_eq!(
                dash_block_reward(height, 0x1a00ffff),
                Ok(DashSubsidy { regular, treasury })
            );
            assert_eq!(block_reward("dash", height), Ok(regular));
        }
        assert_eq!(cumulative_reward("dash", 0), Ok(50 * u128::from(COIN)));
        assert_eq!(
            cumulative_reward("dash", DASH_V20),
            Err(Error::MissingBlockContext)
        );
        assert_eq!(
            reward_in_range("dash", DASH_V20 - 1, DASH_V20),
            Err(Error::MissingBlockContext)
        );
        assert_eq!(
            reward_in_range("dash", DASH_V20, 2_102_401),
            Ok(114_625 * 205_304_206u128 + 190_639_620)
        );
        let max = u64::MAX;
        let total = reward_in_range("dash", DASH_V20, max).unwrap();
        assert_eq!(
            total,
            reward_in_range("dash", DASH_V20, max - 1).unwrap() + 11
        );
    }
}

//! Block reward and cumulative-supply calculations across networks. Port of
//! `reward.go`.

pub use crate::Error;

use purecrypto::bignum::Uint;

#[derive(Clone, Copy)]
enum RewardModel {
    Halving,
    Doge,
    Dash,
    Zero,
}

struct ChainRewardInfo {
    model: RewardModel,
    initial_reward: u64,
    halving_interval: u64,
}

fn chain_config(network: &str) -> Option<ChainRewardInfo> {
    let cfg = |model, initial_reward, halving_interval| {
        Some(ChainRewardInfo {
            model,
            initial_reward,
            halving_interval,
        })
    };
    const COIN: u64 = 100_000_000;
    match network {
        "bitcoin" | "namecoin" | "bitcoin-cash" | "bitcoin-testnet" => {
            cfg(RewardModel::Halving, 50 * COIN, 210_000)
        }
        // Bitcoin Core's regtest halves every 150 blocks
        "bitcoin-regtest" => cfg(RewardModel::Halving, 50 * COIN, 150),
        "litecoin" => cfg(RewardModel::Halving, 50 * COIN, 840_000),
        "monacoin" => cfg(RewardModel::Halving, 50 * COIN, 1_051_200),
        "dogecoin" => cfg(RewardModel::Doge, 0, 0),
        "dash" => cfg(RewardModel::Dash, 5 * COIN, 0),
        "electraproto" => cfg(RewardModel::Zero, 0, 0),
        _ => None,
    }
}

/// Returns the block reward at `block_height` for `network`, in the
/// network's smallest unit (satoshis, koinus, duffs, ...).
///
/// Every supported schedule fits a `u64`: the largest reward is Dogecoin's
/// early 1,000,000 DOGE (10^14 koinus).
pub fn block_reward(network: &str, block_height: u64) -> Result<u64, Error> {
    let info = chain_config(network).ok_or(Error::UnsupportedNetwork)?;
    Ok(match info.model {
        RewardModel::Halving => {
            halving_block_reward(info.initial_reward, info.halving_interval, block_height)
        }
        RewardModel::Doge => doge_block_reward(block_height),
        RewardModel::Dash => dash_block_reward(info.initial_reward, block_height),
        RewardModel::Zero => 0,
    })
}

fn halving_block_reward(base_reward: u64, halving_interval: u64, block_height: u64) -> u64 {
    let halving_count = block_height / halving_interval;
    if halving_count > 32 {
        return 0;
    }
    base_reward >> halving_count
}

fn doge_block_reward(block_height: u64) -> u64 {
    if block_height >= 600_000 {
        return 10_000 * 100_000_000;
    }
    let halving_index = block_height / 100_000; // 0..5
    let doge = 1_000_000u64 >> halving_index;
    doge * 100_000_000
}

/// Blocks per Dash reward year.
const DASH_BLOCKS_PER_YEAR: u64 = 210_240;

/// The first Dash reward year whose reward `5 DASH * (13/14)^year` rounds
/// down to zero (it is 1 duff in year 270); every later year is zero too.
/// Stopping there bounds the powers whatever the height.
const DASH_ZERO_YEAR: u64 = 271;

/// The integer behind the Dash formula's exact powers. The largest values it
/// holds are `14^DASH_ZERO_YEAR` (log2 = 271 * 3.807 = 1031.8 bits) and
/// `5 * 10^8 * 13^DASH_ZERO_YEAR` (28.9 + 271 * 3.700 = 1031.7 bits), so
/// 17 limbs (1088 bits) hold them where 16 (1024) would not; [`mul_small`]
/// checks it. Fixed width, on the stack: no heap. Nothing here is secret:
/// purecrypto's constant-time `Uint` is used for its fixed width only.
type DashInt = Uint<17>;

/// `a * m`, which must not overflow [`DashInt`].
fn mul_small(a: &DashInt, m: u64) -> DashInt {
    let (lo, hi) = a.mul_wide(&DashInt::from_u64(m));
    assert!(bool::from(hi.is_zero()), "Dash reward arithmetic overflow");
    lo
}

/// `num / den` as a `u64`; the quotient is at most the base reward.
fn div_to_u64(num: &DashInt, den: &DashInt) -> u64 {
    let (q, _) = num.divrem(den);
    let mut b = [0u8; 17 * 8];
    q.write_be_bytes(&mut b);
    let (high, low) = b.split_at(b.len() - 8);
    assert!(high.iter().all(|&x| x == 0), "Dash reward out of range");
    u64::from_be_bytes(low.try_into().unwrap())
}

/// The Dash formula `base_reward * 13^year / 14^year` as its numerator and
/// denominator, stepped a year at a time.
struct DashYear {
    num: DashInt,
    den: DashInt,
}

impl DashYear {
    /// Year 0: `base_reward / 1`.
    fn first(base_reward: u64) -> DashYear {
        DashYear {
            num: DashInt::from_u64(base_reward),
            den: DashInt::ONE,
        }
    }

    /// The following year's fraction.
    fn next(&self) -> DashYear {
        DashYear {
            num: mul_small(&self.num, 13),
            den: mul_small(&self.den, 14),
        }
    }

    /// The per-block reward of the year, rounded down.
    fn reward(&self) -> u64 {
        div_to_u64(&self.num, &self.den)
    }
}

fn dash_block_reward(base_reward: u64, block_height: u64) -> u64 {
    dash_yearly(base_reward, block_height / DASH_BLOCKS_PER_YEAR)
}

/// Returns the total minted coins from block 0 through `block_height`
/// (inclusive) for `network`, in the network's smallest unit.
///
/// Every supported schedule fits a `u128` at any `u64` height: the largest
/// is Dogecoin's, which mints 10,000 DOGE per block forever and reaches
/// about 1.8 * 10^31 koinus at `u64::MAX`, far below 2^128 (3.4 * 10^38).
pub fn cumulative_reward(network: &str, block_height: u64) -> Result<u128, Error> {
    let info = chain_config(network).ok_or(Error::UnsupportedNetwork)?;
    Ok(match info.model {
        RewardModel::Halving => {
            cumulative_halving(info.initial_reward, info.halving_interval, block_height)
        }
        RewardModel::Doge => cumulative_doge(block_height),
        RewardModel::Dash => cumulative_dash(info.initial_reward, block_height),
        RewardModel::Zero => 0,
    })
}

fn cumulative_halving(base_reward: u64, halving_interval: u64, block_height: u64) -> u128 {
    // u128: `block_height + 1` does not fit a u64 at u64::MAX. The total is
    // below 2 * halving_interval * base_reward.
    let mut blocks_needed = u128::from(block_height) + 1;
    let mut total = 0u128;
    let mut reward = u128::from(base_reward);
    let mut i = 0;
    while i < 33 && blocks_needed > 0 && reward > 0 {
        let interval_size = u128::from(halving_interval).min(blocks_needed);
        total += interval_size * reward;
        blocks_needed -= interval_size;
        reward >>= 1;
        i += 1;
    }
    total
}

fn cumulative_doge(block_height: u64) -> u128 {
    const INTERVAL: u128 = 100_000;
    const COIN: u128 = 100_000_000;
    // u128: `block_height + 1` does not fit a u64 at u64::MAX
    let blocks = u128::from(block_height) + 1;
    let mut total = 0u128;

    // six halving intervals, from 1,000,000 DOGE per block
    for i in 0..6u32 {
        let interval_start = INTERVAL * u128::from(i);
        if blocks <= interval_start {
            return total;
        }
        let in_interval = (blocks - interval_start).min(INTERVAL);
        total += in_interval * ((1_000_000 >> i) * COIN);
    }
    // then a fixed 10,000 DOGE per block: at most 2^64 * 10^12 < 2^104
    let leftover = blocks.saturating_sub(6 * INTERVAL);
    total + leftover * (10_000 * COIN)
}

fn cumulative_dash(base_reward: u64, block_height: u64) -> u128 {
    let mut total = 0u128;
    let years = block_height / DASH_BLOCKS_PER_YEAR;
    let remainder = (block_height % DASH_BLOCKS_PER_YEAR) + 1;

    // the reward only decreases, so nothing is minted past the first zero
    // year
    let mut year = DashYear::first(base_reward);
    for _ in 0..years.min(DASH_ZERO_YEAR) {
        total += u128::from(year.reward()) * u128::from(DASH_BLOCKS_PER_YEAR);
        year = year.next();
    }
    let last = if years < DASH_ZERO_YEAR {
        year.reward()
    } else {
        0
    };
    total + u128::from(last) * u128::from(remainder)
}

fn dash_yearly(base_reward: u64, year_index: u64) -> u64 {
    if year_index >= DASH_ZERO_YEAR {
        return 0;
    }
    let mut year = DashYear::first(base_reward);
    for _ in 0..year_index {
        year = year.next();
    }
    year.reward()
}

#[cfg(test)]
mod tests {
    use super::*;

    const COIN: u64 = 100_000_000;

    #[test]
    fn block_rewards() {
        assert_eq!(block_reward("bitcoin", 0).unwrap(), 50 * COIN);
        assert_eq!(block_reward("bitcoin", 209_999).unwrap(), 50 * COIN);
        assert_eq!(block_reward("bitcoin", 210_000).unwrap(), 25 * COIN);
        assert_eq!(block_reward("bitcoin-regtest", 149).unwrap(), 50 * COIN);
        assert_eq!(block_reward("bitcoin-regtest", 150).unwrap(), 25 * COIN);
        assert_eq!(block_reward("litecoin", 0).unwrap(), 50 * COIN);
        assert_eq!(block_reward("dogecoin", 0).unwrap(), 1_000_000 * COIN);
        assert_eq!(block_reward("dogecoin", 600_000).unwrap(), 10_000 * COIN);
        assert_eq!(block_reward("dash", 0).unwrap(), 5 * COIN);
        assert_eq!(block_reward("dash", 210_240).unwrap(), 464_285_714);
        assert_eq!(block_reward("electraproto", 100).unwrap(), 0);
        assert_eq!(block_reward("bitcoin", 100 * 210_000).unwrap(), 0);
        assert!(block_reward("unsupported", 0).is_err());
    }

    #[test]
    fn cumulative_rewards() {
        let coin = u128::from(COIN);
        assert_eq!(cumulative_reward("bitcoin", 0).unwrap(), 50 * coin);
        assert_eq!(cumulative_reward("bitcoin", 1).unwrap(), 100 * coin);
        assert_eq!(
            cumulative_reward("bitcoin", 209_999).unwrap(),
            10_500_000 * coin
        );
        assert_eq!(
            cumulative_reward("bitcoin", 210_000).unwrap(),
            10_500_025 * coin
        );
        assert_eq!(cumulative_reward("dogecoin", 0).unwrap(), 1_000_000 * coin);
        assert_eq!(cumulative_reward("dogecoin", 1).unwrap(), 2_000_000 * coin);
        assert_eq!(
            cumulative_reward("dogecoin", 100_000).unwrap(),
            100_000_500_000 * coin
        );
        assert_eq!(
            cumulative_reward("dogecoin", 600_000).unwrap(),
            196_875_010_000 * coin
        );
        assert_eq!(cumulative_reward("electraproto", 999).unwrap(), 0);
        assert_eq!(cumulative_reward("dash", 0).unwrap(), 5 * coin);
        assert_eq!(cumulative_reward("dash", 1).unwrap(), 10 * coin);
        assert!(cumulative_reward("dash", 210_240).unwrap() > 0);
        assert!(cumulative_reward("unsupported", 0).is_err());
    }

    /// The uncapped Dash formula, computed from whole powers rather than
    /// stepped fractions, to check the cap and the stepping against.
    /// Wider than [`DashInt`], so that years well past the cap (the tests
    /// go to 300: 14^300 is 1142 bits) still compute.
    fn dash_formula(year: u32) -> u64 {
        type Wide = Uint<20>;
        let mul = |a: Wide, m: u64| {
            let (lo, hi) = a.mul_wide(&Wide::from_u64(m));
            assert!(bool::from(hi.is_zero()));
            lo
        };
        let mut num = Wide::from_u64(5 * COIN);
        let mut den = Wide::ONE;
        for _ in 0..year {
            num = mul(num, 13);
            den = mul(den, 14);
        }
        let (q, _) = num.divrem(&den);
        let mut b = [0u8; 20 * 8];
        q.write_be_bytes(&mut b);
        let (high, low) = b.split_at(b.len() - 8);
        assert!(high.iter().all(|&x| x == 0));
        u64::from_be_bytes(low.try_into().unwrap())
    }

    /// The bound behind [`DashInt`]'s width: the powers reached by the
    /// arithmetic (a year past the zero year) fit 17 limbs, and would not
    /// fit 16.
    #[test]
    fn dash_int_width() {
        let mut num = DashInt::from_u64(5 * COIN);
        let mut den = DashInt::ONE;
        for _ in 0..DASH_ZERO_YEAR {
            num = mul_small(&num, 13); // panics on overflow
            den = mul_small(&den, 14);
        }
        assert_eq!(den.bit_len(), 1032);
        assert_eq!(num.bit_len(), 1032);
        assert!(den.bit_len() > 16 * 64 && den.bit_len() <= 17 * 64);
    }

    #[test]
    fn dash_zero_year_is_exact() {
        let last = (DASH_ZERO_YEAR - 1) as u32;
        assert_eq!(dash_formula(last), 1);
        assert_eq!(dash_formula(last + 1), 0);
        for year in 0..DASH_ZERO_YEAR + 5 {
            assert_eq!(
                dash_yearly(5 * COIN, year),
                dash_formula(year as u32),
                "year {year}"
            );
            assert_eq!(
                block_reward("dash", year * DASH_BLOCKS_PER_YEAR).unwrap(),
                dash_formula(year as u32)
            );
        }
        // the cumulative total matches a plain per-year sum, before and after
        // the reward reaches zero
        for (years, extra) in [(3u64, 17u64), (270, 0), (271, 5), (300, 210_239)] {
            let mut want = 0u128;
            for y in 0..years {
                want += u128::from(dash_formula(y as u32)) * u128::from(DASH_BLOCKS_PER_YEAR);
            }
            want += u128::from(dash_formula(years as u32)) * u128::from(extra + 1);
            assert_eq!(
                cumulative_reward("dash", years * DASH_BLOCKS_PER_YEAR + extra).unwrap(),
                want,
                "{years} years"
            );
        }
    }

    /// Extreme heights neither overflow nor take unbounded time.
    #[test]
    fn extreme_heights() {
        let coin = u128::from(COIN);
        let max = u64::MAX;

        // bitcoin: the full schedule, 210,000 blocks at each of 33 rewards
        let mut supply = 0u128;
        for halving in 0..33 {
            supply += 210_000 * ((50 * coin) >> halving);
        }
        assert_eq!(cumulative_reward("bitcoin", max).unwrap(), supply);
        assert_eq!(
            cumulative_reward("bitcoin", 33 * 210_000 - 1).unwrap(),
            supply
        );
        assert_eq!(block_reward("bitcoin", max).unwrap(), 0);
        for net in ["litecoin", "monacoin", "namecoin", "bitcoin-cash"] {
            assert!(cumulative_reward(net, max).unwrap() > 0, "{net}");
            assert_eq!(block_reward(net, max).unwrap(), 0, "{net}");
        }

        // dogecoin: 10,000 DOGE for every block from 600,000 on; the largest
        // total of any network
        let at_600k = cumulative_reward("dogecoin", 599_999).unwrap();
        assert_eq!(at_600k, 196_875_000_000 * coin);
        let doge_max = cumulative_reward("dogecoin", max).unwrap();
        assert_eq!(
            doge_max,
            at_600k + (u128::from(max) + 1 - 600_000) * (10_000 * coin)
        );
        assert_eq!(
            doge_max,
            18_446_744_073_709_551_616_000_000_000_000 - 600_000 * 10_000 * coin + at_600k
        );
        assert_eq!(block_reward("dogecoin", max).unwrap(), 10_000 * COIN);

        // dash: nothing is minted once the reward is zero
        assert_eq!(block_reward("dash", max).unwrap(), 0);
        let total = cumulative_reward("dash", max).unwrap();
        assert_eq!(
            total,
            cumulative_reward("dash", DASH_ZERO_YEAR * DASH_BLOCKS_PER_YEAR).unwrap()
        );
        assert!(total > cumulative_reward("dash", 269 * DASH_BLOCKS_PER_YEAR).unwrap());

        assert_eq!(cumulative_reward("electraproto", max).unwrap(), 0);
    }
}

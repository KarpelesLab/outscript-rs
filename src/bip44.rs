//! BIP-44 style derivation paths: `m/purpose'/coin_type'/account'/change/index`.
//!
//! [`Bip44Path`] holds the five levels of BIP-44 (and of BIP-49, BIP-84,
//! BIP-86 and Cardano's CIP-1852, which only change the purpose) and yields
//! the `u32` indices that `bip32`'s `derive_path` (or `slip10`'s) takes. The [`coin`] constants are the SLIP-44
//! coin types of the networks this crate supports, and [`coin_type`] maps the
//! crate's network names to them.
//!
//! Ed25519 chains derive with SLIP-10, which has only hardened children, so
//! their wallets harden every level: [`solana_path`] is Phantom's, Solflare's
//! and `solana-keygen`'s `m/44'/501'/account'/0'`, and
//! [`Bip44Path::hardened_indices`] gives Sui's `m/44'/784'/account'/0'/0'`.
//!
//! Nothing here needs a curve or a heap; the module is always built.
//!
//! ```
//! use outscript::bip44::{Bip44Path, coin};
//!
//! let path = Bip44Path::bip84(coin::BITCOIN, 0, 0, 5).unwrap();
//! assert_eq!(path.to_string(), "m/84'/0'/0'/0/5");
//! assert_eq!(path.account_indices(), [84 | 1 << 31, 1 << 31, 1 << 31]);
//! let eth = Bip44Path::bip44(coin::ETHEREUM, 0, 0, 0).unwrap();
//! assert_eq!(eth.to_string(), "m/44'/60'/0'/0/0");
//! ```

use core::fmt;

pub use crate::Error;

/// The hardened-index offset (2^31), as in [`bip32::HARDENED`](crate::bip32).
const HARDENED: u32 = 0x8000_0000;

/// BIP-44 purpose: P2PKH, and the generic multi-coin layout.
pub const PURPOSE_BIP44: u32 = 44;
/// BIP-49 purpose: P2WPKH nested in P2SH.
pub const PURPOSE_BIP49: u32 = 49;
/// BIP-84 purpose: native P2WPKH.
pub const PURPOSE_BIP84: u32 = 84;
/// BIP-86 purpose: single-key P2TR (key-path only).
pub const PURPOSE_BIP86: u32 = 86;
/// CIP-1852 purpose: Cardano Shelley wallets.
pub const PURPOSE_CIP1852: u32 = 1852;

/// SLIP-44 registered coin types, from the registry at
/// <https://github.com/satoshilabs/slips/blob/bc4de0a9797c2703325fae264919402079adad76/slip-0044.md>.
pub mod coin {
    /// Bitcoin (BTC).
    pub const BITCOIN: u32 = 0;
    /// Testnet, for every coin.
    pub const TESTNET: u32 = 1;
    /// Litecoin (LTC).
    pub const LITECOIN: u32 = 2;
    /// Dogecoin (DOGE).
    pub const DOGECOIN: u32 = 3;
    /// Dash (DASH).
    pub const DASH: u32 = 5;
    /// Namecoin (NMC).
    pub const NAMECOIN: u32 = 7;
    /// Monacoin (MONA).
    pub const MONACOIN: u32 = 22;
    /// Ether (ETH), also used by most EVM networks.
    pub const ETHEREUM: u32 = 60;
    /// Ether Classic (ETC).
    pub const ETHEREUM_CLASSIC: u32 = 61;
    /// Cosmos Hub (ATOM).
    pub const COSMOS: u32 = 118;
    /// Monero (XMR).
    pub const MONERO: u32 = 128;
    /// Zcash (ZEC).
    pub const ZCASH: u32 = 133;
    /// XRP Ledger (XRP).
    pub const XRP: u32 = 144;
    /// Bitcoin Cash (BCH).
    pub const BITCOIN_CASH: u32 = 145;
    /// Stellar Lumens (XLM).
    pub const STELLAR: u32 = 148;
    /// Tron (TRX).
    pub const TRON: u32 = 195;
    /// Polkadot (DOT).
    pub const POLKADOT: u32 = 354;
    /// Kusama (KSM).
    pub const KUSAMA: u32 = 434;
    /// Solana (SOL).
    pub const SOLANA: u32 = 501;
    /// Electra Protocol (XEP).
    pub const ELECTRA_PROTOCOL: u32 = 597;
    /// The Open Network (TON).
    pub const TON: u32 = 607;
    /// Massa (MAS).
    pub const MASSA: u32 = 632;
    /// Aptos (APT).
    pub const APTOS: u32 = 637;
    /// Sui (SUI).
    pub const SUI: u32 = 784;
    /// Zano (ZANO).
    pub const ZANO: u32 = 1018;
    /// Cardano (ADA), under the CIP-1852 purpose.
    pub const CARDANO: u32 = 1815;
    /// Kaspa (KAS).
    pub const KASPA: u32 = 111_111;
}

/// The SLIP-44 coin type of one of this crate's network names, or `None`.
///
/// This registry lookup is available independently of chain features.
/// Recognized test networks map to [`coin::TESTNET`] per SLIP-44. A wallet
/// may use a different path, such as retaining the mainnet path for testing.
/// `evm`, `eth` and `ethereum` map to [`coin::ETHEREUM`]. `cosmos` identifies
/// Cosmos Hub.
pub fn coin_type(network: &str) -> Option<u32> {
    Some(match network {
        "bitcoin" => coin::BITCOIN,
        "bitcoin-testnet"
        | "bitcoin-regtest"
        | "bitcoin-cash-testnet"
        | "bitcoin-cash-regtest"
        | "litecoin-testnet"
        | "cardano-testnet"
        | "zcash-testnet"
        | "xrp-testnet"
        | "ton-testnet"
        | "kaspa-testnet"
        | "kaspa-simnet"
        | "kaspa-devnet" => coin::TESTNET,
        "litecoin" => coin::LITECOIN,
        "dogecoin" => coin::DOGECOIN,
        "dash" => coin::DASH,
        "namecoin" => coin::NAMECOIN,
        "monacoin" => coin::MONACOIN,
        "electraproto" => coin::ELECTRA_PROTOCOL,
        "bitcoin-cash" | "bitcoincash" => coin::BITCOIN_CASH,
        "evm" | "eth" | "ethereum" => coin::ETHEREUM,
        "ethereum-classic" => coin::ETHEREUM_CLASSIC,
        "tron" => coin::TRON,
        "solana" => coin::SOLANA,
        "cardano" | "cardano-mainnet" => coin::CARDANO,
        "zcash" => coin::ZCASH,
        "monero" => coin::MONERO,
        "zano" => coin::ZANO,
        "massa" => coin::MASSA,
        "stellar" => coin::STELLAR,
        "sui" => coin::SUI,
        "aptos" => coin::APTOS,
        "xrp" => coin::XRP,
        "cosmos" => coin::COSMOS,
        "kaspa" => coin::KASPA,
        "ton" => coin::TON,
        "polkadot" => coin::POLKADOT,
        "kusama" => coin::KUSAMA,
        _ => return None,
    })
}

/// A five-level BIP-44 path: `m/purpose'/coin_type'/account'/change/index`.
///
/// The first three levels are hardened, the last two are not
/// ([`indices`](Self::indices)); every value is below 2^31. Iterating over
/// the path (by value or by reference) yields [`indices`](Self::indices), so
/// it can be passed straight to `derive_path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bip44Path {
    purpose: u32,
    coin_type: u32,
    account: u32,
    change: u32,
    index: u32,
}

impl Bip44Path {
    /// Builds a path. Fails with [`Error::Overflow`] if a value is 2^31 or
    /// more (they are given without the hardened bit).
    pub fn new(
        purpose: u32,
        coin_type: u32,
        account: u32,
        change: u32,
        index: u32,
    ) -> Result<Bip44Path, Error> {
        if [purpose, coin_type, account, change, index]
            .iter()
            .any(|&v| v >= HARDENED)
        {
            return Err(Error::Overflow);
        }
        Ok(Bip44Path {
            purpose,
            coin_type,
            account,
            change,
            index,
        })
    }

    /// `m/44'/coin_type'/account'/change/index` (BIP-44).
    pub fn bip44(coin_type: u32, account: u32, change: u32, index: u32) -> Result<Self, Error> {
        Self::new(PURPOSE_BIP44, coin_type, account, change, index)
    }

    /// `m/49'/coin_type'/account'/change/index` (BIP-49, P2WPKH in P2SH).
    pub fn bip49(coin_type: u32, account: u32, change: u32, index: u32) -> Result<Self, Error> {
        Self::new(PURPOSE_BIP49, coin_type, account, change, index)
    }

    /// `m/84'/coin_type'/account'/change/index` (BIP-84, P2WPKH).
    pub fn bip84(coin_type: u32, account: u32, change: u32, index: u32) -> Result<Self, Error> {
        Self::new(PURPOSE_BIP84, coin_type, account, change, index)
    }

    /// `m/86'/coin_type'/account'/change/index` (BIP-86, P2TR).
    pub fn bip86(coin_type: u32, account: u32, change: u32, index: u32) -> Result<Self, Error> {
        Self::new(PURPOSE_BIP86, coin_type, account, change, index)
    }

    /// `m/1852'/1815'/account'/role/index` (Cardano CIP-1852; role 0 is
    /// external, 1 change, 2 staking). Cardano derives it with BIP32-Ed25519
    /// (`cardano_derive`), not BIP-32 or SLIP-10.
    pub fn cip1852(account: u32, role: u32, index: u32) -> Result<Self, Error> {
        Self::new(PURPOSE_CIP1852, coin::CARDANO, account, role, index)
    }

    /// The purpose (without the hardened bit).
    pub fn purpose(&self) -> u32 {
        self.purpose
    }

    /// The SLIP-44 coin type (without the hardened bit).
    pub fn coin_type(&self) -> u32 {
        self.coin_type
    }

    /// The account (without the hardened bit).
    pub fn account(&self) -> u32 {
        self.account
    }

    /// The change level: 0 for receiving addresses, 1 for change.
    pub fn change(&self) -> u32 {
        self.change
    }

    /// The address index.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// The five indices, the first three hardened.
    pub fn indices(&self) -> [u32; 5] {
        [
            self.purpose | HARDENED,
            self.coin_type | HARDENED,
            self.account | HARDENED,
            self.change,
            self.index,
        ]
    }

    /// The five indices, all hardened, for SLIP-10 Ed25519 wallets that
    /// harden every level (Sui's `m/44'/784'/account'/0'/0'`).
    pub fn hardened_indices(&self) -> [u32; 5] {
        self.indices().map(|i| i | HARDENED)
    }

    /// The account level, `m/purpose'/coin_type'/account'`: where the
    /// account xpub is exported.
    pub fn account_indices(&self) -> [u32; 3] {
        let [p, c, a, _, _] = self.indices();
        [p, c, a]
    }
}

impl fmt::Display for Bip44Path {
    /// The canonical form, `m/84'/0'/0'/0/5`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "m/{}'/{}'/{}'/{}/{}",
            self.purpose, self.coin_type, self.account, self.change, self.index
        )
    }
}

impl IntoIterator for Bip44Path {
    type Item = u32;
    type IntoIter = core::array::IntoIter<u32, 5>;
    fn into_iter(self) -> Self::IntoIter {
        self.indices().into_iter()
    }
}

impl IntoIterator for &Bip44Path {
    type Item = u32;
    type IntoIter = core::array::IntoIter<u32, 5>;
    fn into_iter(self) -> Self::IntoIter {
        self.indices().into_iter()
    }
}

/// Solana's wallet path `m/44'/501'/account'/0'`, every level hardened, as
/// Phantom, Solflare and `solana-keygen` derive it with SLIP-10 (account 0
/// is the first wallet). Fails with [`Error::Overflow`] if `account` is
/// 2^31 or more.
pub fn solana_path(account: u32) -> Result<[u32; 4], Error> {
    if account >= HARDENED {
        return Err(Error::Overflow);
    }
    Ok([
        PURPOSE_BIP44 | HARDENED,
        coin::SOLANA | HARDENED,
        account | HARDENED,
        HARDENED,
    ])
}

/// The SEP-0005 Stellar path `m/44'/148'/account'`, every level hardened.
/// Fails with [`Error::Overflow`] if `account` is 2^31 or more.
pub fn stellar_path(account: u32) -> Result<[u32; 3], Error> {
    if account >= HARDENED {
        return Err(Error::Overflow);
    }
    Ok([
        PURPOSE_BIP44 | HARDENED,
        coin::STELLAR | HARDENED,
        account | HARDENED,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indices_and_display() {
        let p = Bip44Path::bip86(coin::TESTNET, 2, 1, 7).unwrap();
        assert_eq!(p.to_string(), "m/86'/1'/2'/1/7");
        assert_eq!(
            p.indices(),
            [86 | HARDENED, 1 | HARDENED, 2 | HARDENED, 1, 7]
        );
        assert_eq!(p.into_iter().collect::<std::vec::Vec<_>>(), p.indices());
        assert_eq!(p.hardened_indices(), [86, 1, 2, 1, 7].map(|i| i | HARDENED));
        assert_eq!(
            Bip44Path::cip1852(0, 2, 0).unwrap().to_string(),
            "m/1852'/1815'/0'/2/0"
        );
        assert_eq!(
            Bip44Path::bip49(coin::LITECOIN, 0, 0, 0)
                .unwrap()
                .to_string(),
            "m/49'/2'/0'/0/0"
        );
        assert_eq!(Bip44Path::bip44(0, HARDENED, 0, 0), Err(Error::Overflow));
        assert_eq!(Bip44Path::bip84(0, 0, 0, u32::MAX), Err(Error::Overflow));
        assert_eq!(
            solana_path(3).unwrap(),
            [44 | HARDENED, 501 | HARDENED, 3 | HARDENED, HARDENED]
        );
        assert_eq!(solana_path(HARDENED), Err(Error::Overflow));
        assert_eq!(
            stellar_path(0).unwrap(),
            [44 | HARDENED, 148 | HARDENED, HARDENED]
        );
    }

    #[test]
    fn network_coin_types() {
        for (network, expected) in [
            ("bitcoin", 0),
            ("litecoin", 2),
            ("dogecoin", 3),
            ("dash", 5),
            ("namecoin", 7),
            ("monacoin", 22),
            ("evm", 60),
            ("eth", 60),
            ("ethereum", 60),
            ("ethereum-classic", 61),
            ("cosmos", 118),
            ("monero", 128),
            ("zcash", 133),
            ("xrp", 144),
            ("bitcoin-cash", 145),
            ("bitcoincash", 145),
            ("stellar", 148),
            ("tron", 195),
            ("polkadot", 354),
            ("kusama", 434),
            ("solana", 501),
            ("electraproto", 597),
            ("ton", 607),
            ("massa", 632),
            ("aptos", 637),
            ("sui", 784),
            ("zano", 1018),
            ("cardano", 1815),
            ("cardano-mainnet", 1815),
            ("kaspa", 111_111),
        ] {
            assert_eq!(coin_type(network), Some(expected), "{network}");
        }
        for network in [
            "bitcoin-testnet",
            "bitcoin-regtest",
            "bitcoin-cash-testnet",
            "bitcoin-cash-regtest",
            "litecoin-testnet",
            "cardano-testnet",
            "zcash-testnet",
            "xrp-testnet",
            "ton-testnet",
            "kaspa-testnet",
            "kaspa-simnet",
            "kaspa-devnet",
        ] {
            assert_eq!(coin_type(network), Some(1), "{network}");
        }
        #[cfg(feature = "sui")]
        assert_eq!(coin::SUI, crate::sui::COIN_TYPE);
        #[cfg(feature = "aptos")]
        assert_eq!(coin::APTOS, crate::aptos::COIN_TYPE);
        #[cfg(feature = "cosmos")]
        assert_eq!(coin::COSMOS, crate::cosmos::COIN_TYPE);
        assert_eq!(coin_type("nope-testnet"), None);
        assert_eq!(coin_type("nope"), None);
    }
}

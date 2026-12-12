//! The addresses of the standard wallets of a key, without a heap.
//!
//! A wallet's address is the hash of its `StateInit` cell, whose two
//! references are the wallet code (a constant, known here by its hash and
//! depth) and the initial data (a single cell of a few fields and the
//! key). Both cells are hashed directly, as `Cell::hash` would hash them,
//! so that no cell needs building. The `alloc` wallets of
//! `ton::wallet` give the same addresses.

use purecrypto::hash::{Digest, Sha256};

use super::address::Address;

/// The representation hash of the wallet v4r2 code cell.
const V4R2_CODE_HASH: [u8; 32] = [
    0xfe, 0xb5, 0xff, 0x68, 0x20, 0xe2, 0xff, 0x0d, 0x94, 0x83, 0xe7, 0xe0, 0xd6, 0x2c, 0x81, 0x7d,
    0x84, 0x67, 0x89, 0xfb, 0x4a, 0xe5, 0x80, 0xc8, 0x78, 0x86, 0x6d, 0x95, 0x9d, 0xab, 0xd5, 0xc0,
];
/// The depth of the wallet v4r2 code cell.
const V4R2_CODE_DEPTH: u16 = 7;
/// The representation hash of the wallet v5r1 code cell.
const V5R1_CODE_HASH: [u8; 32] = [
    0x20, 0x83, 0x4b, 0x7b, 0x72, 0xb1, 0x12, 0x14, 0x7e, 0x1b, 0x2f, 0xb4, 0x57, 0xb8, 0x4e, 0x74,
    0xd1, 0xa3, 0x0f, 0x04, 0xf7, 0x37, 0xd4, 0xf6, 0x2a, 0x66, 0x8e, 0x95, 0x52, 0xd2, 0xb7, 0x2f,
];
/// The depth of the wallet v5r1 code cell.
const V5R1_CODE_DEPTH: u16 = 6;

/// The default v4r2 subwallet id (before the workchain is added).
const V4_DEFAULT_SUBWALLET_ID: u32 = 698_983_191;

/// Bits written most significant first into a fixed buffer.
struct Bits {
    buf: [u8; 41],
    len: usize,
}

impl Bits {
    fn new() -> Self {
        Bits {
            buf: [0; 41],
            len: 0,
        }
    }

    fn bit(&mut self, b: bool) {
        if b {
            self.buf[self.len / 8] |= 0x80 >> (self.len % 8);
        }
        self.len += 1;
    }

    fn bytes(&mut self, data: &[u8]) {
        for &byte in data {
            for i in 0..8 {
                self.bit(byte & (0x80 >> i) != 0);
            }
        }
    }

    /// The hash of an ordinary cell of these bits and no references: the
    /// descriptors, then the data with its completion tag.
    fn leaf_hash(mut self) -> [u8; 32] {
        let n = self.len;
        let d2 = (n.div_ceil(8) + n / 8) as u8;
        if !n.is_multiple_of(8) {
            self.bit(true);
        }
        let mut h = Sha256::new();
        h.update(&[0, d2]);
        h.update(&self.buf[..n.div_ceil(8)]);
        h.finalize()
    }
}

/// The hash of a `StateInit` with `code` and `data` (a leaf), and nothing
/// else: the bits `00110` (no split depth, not special, code, data, no
/// library) and the two references.
fn state_init_hash(code_hash: &[u8; 32], code_depth: u16, data_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    // two references; 5 bits, so one byte holding `00110` and the tag
    h.update(&[2, 1, 0b0011_0100]);
    h.update(&code_depth.to_be_bytes());
    h.update(&0u16.to_be_bytes());
    h.update(code_hash);
    h.update(data_hash);
    h.finalize()
}

/// The address of the default wallet v4r2 of `public_key` in `workchain`
/// (subwallet id 698983191 plus the workchain), as
/// `WalletV4R2::new(public_key, workchain).address()` gives it. The
/// address is the same on every network.
pub fn wallet_v4r2_address(public_key: &[u8; 32], workchain: i8) -> Address {
    let subwallet = V4_DEFAULT_SUBWALLET_ID.wrapping_add(workchain as i32 as u32);
    let mut data = Bits::new();
    data.bytes(&0u32.to_be_bytes()); // seqno
    data.bytes(&subwallet.to_be_bytes());
    data.bytes(public_key);
    data.bit(false); // no plugins
    let data = data.leaf_hash();
    Address::new(
        workchain,
        state_init_hash(&V4R2_CODE_HASH, V4R2_CODE_DEPTH, &data),
    )
}

/// The address of the default wallet v5r1 of `public_key` in `workchain` of
/// the network with `global_id` (-239 on the mainnet, -3 on the testnet):
/// subwallet number 0, as `WalletV5R1::new(public_key, workchain,
/// global_id).address()` gives it. The wallet id folds in the network, so
/// the address differs between the mainnet and the testnet.
pub fn wallet_v5r1_address(public_key: &[u8; 32], workchain: i8, global_id: i32) -> Address {
    // the client context: 1, the workchain, version 0, subwallet number 0
    let context = 1u32 << 31 | (workchain as u8 as u32) << 23;
    let wallet_id = global_id as u32 ^ context;
    let mut data = Bits::new();
    data.bit(true); // signatures allowed
    data.bytes(&0u32.to_be_bytes()); // seqno
    data.bytes(&wallet_id.to_be_bytes());
    data.bytes(public_key);
    data.bit(false); // no extensions
    let data = data.leaf_hash();
    Address::new(
        workchain,
        state_init_hash(&V5R1_CODE_HASH, V5R1_CODE_DEPTH, &data),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The v4r2 and v5r1 wallets of `testdata/toncenter_mainnet.txt`: their
    /// keys (from `v4_data` and `v5_data`, the accounts' data cells) give
    /// their addresses (`v4_address`, `v5_address`).
    #[test]
    fn toncenter_mainnet_wallets() {
        let v4: [u8; 32] =
            hex::decode("ebfd73b78323a49a6b1154b36a5c03688fdd2ba307f0c5406365d42e019e13e1")
                .unwrap()
                .try_into()
                .unwrap();
        let v5: [u8; 32] =
            hex::decode("32568201d413f3aea521a4fc9ba7d82dcecce7a307fe81ddc0c3ff28e21207bf")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(
            wallet_v4r2_address(&v4, 0),
            Address::from_raw("0:8D68EF5502FDAADEAE67E00883792E6AFE2FF949CE040FA89AB1FC7009B1C523")
                .unwrap()
        );
        assert_eq!(
            wallet_v5r1_address(&v5, 0, -239),
            Address::from_raw("0:529ACFAEA5D872D35DAB8A3C0F51450FC7083C3FE1070FCC5DAA8731BF03F0C7")
                .unwrap()
        );
    }

    /// The code constants are those of the wallet code cells, and the
    /// addresses those of the `alloc` wallets, on other keys, workchains
    /// and networks too.
    #[cfg(feature = "alloc")]
    #[test]
    fn agrees_with_cell_wallets() {
        use crate::ton::wallet::{self, WalletV4R2, WalletV5R1};
        let v4 = wallet::wallet_v4r2_code();
        assert_eq!((v4.hash(), v4.depth()), (V4R2_CODE_HASH, V4R2_CODE_DEPTH));
        let v5 = wallet::wallet_v5r1_code();
        assert_eq!((v5.hash(), v5.depth()), (V5R1_CODE_HASH, V5R1_CODE_DEPTH));
        for seed in 0u8..4 {
            let pk = crate::crypto::ed25519::public_from_seed(&[seed; 32]);
            for wc in [0, -1] {
                assert_eq!(
                    wallet_v4r2_address(&pk, wc),
                    WalletV4R2::new(pk, wc).address().unwrap()
                );
                for net in [wallet::MAINNET_GLOBAL_ID, wallet::TESTNET_GLOBAL_ID] {
                    assert_eq!(
                        wallet_v5r1_address(&pk, wc, net),
                        WalletV5R1::new(pk, wc, net).address().unwrap()
                    );
                }
            }
        }
    }
}

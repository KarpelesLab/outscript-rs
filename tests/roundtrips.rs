//! Reproducible cross-chain properties through the public API.
//! These exercise serialization, not the validity of a spend on a live network.

#![cfg(all(
    feature = "alloc",
    any(
        feature = "bitcoin",
        feature = "zcash",
        feature = "evm",
        feature = "monero",
        feature = "solana"
    )
))]

use outscript::hash::dsha256;

// Make each case independent, including units around the limits of exact
// floating-point representation, whole coins, and the full integer range.
fn cases() -> impl Iterator<Item = (u8, [u8; 32], u64, String)> {
    (0..=u8::MAX).map(|i| {
        let bytes = dsha256(&[i]);
        let amount = match i {
            0 => 0,
            1 => 1,
            2 => 99_999_999,
            3 => 100_000_000,
            4 => 100_000_001,
            5 => (1 << 53) - 1,
            6 => 1 << 53,
            7 => (1 << 53) + 1,
            254 => u64::MAX - 1,
            255 => u64::MAX,
            _ => u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        };
        (i, bytes, amount, format!("東京 🦀 &?=+#%/{i}"))
    })
}

#[cfg(feature = "bitcoin")]
#[test]
fn bitcoin_amounts_addresses_and_requests() {
    use outscript::{
        BtcAmount, decode_bitcoin_based_address, encode_address_to_slice, uri::BitcoinUri,
    };
    for (i, bytes, units, label) in cases() {
        let amount = BtcAmount(units);
        assert_eq!(
            BtcAmount::from_text(&amount.to_decimal_string()).unwrap(),
            amount
        );
        #[cfg(feature = "serde")]
        {
            let json = serde_json::to_string(&amount).unwrap();
            assert_eq!(serde_json::from_str::<BtcAmount>(&json).unwrap(), amount);
        }
        let (format, script) = match i % 4 {
            0 => (
                "p2pkh",
                [&[0x76, 0xa9, 20][..], &bytes[..20], &[0x88, 0xac]].concat(),
            ),
            1 => ("p2sh", [&[0xa9, 20][..], &bytes[..20], &[0x87]].concat()),
            2 => ("p2wpkh", [&[0, 20][..], &bytes[..20]].concat()),
            _ => ("p2tr", [&[0x51, 32][..], &bytes].concat()),
        };
        let net = if i & 4 == 0 {
            "bitcoin"
        } else {
            "bitcoin-testnet"
        };
        let mut buf = [0; outscript::address::MAX_ADDRESS_LEN];
        let n = encode_address_to_slice(format, &script, net, &mut buf).unwrap();
        let address = std::str::from_utf8(&buf[..n]).unwrap();
        let decoded = decode_bitcoin_based_address(net, address).unwrap();
        assert_eq!(decoded.format, format);
        assert_eq!(&decoded.script[..], script);
        let mut request = BitcoinUri::new("bitcoin").unwrap();
        request.address = Some(address.into());
        request.label = Some(label);
        request.amount = Some(amount);
        let parsed = BitcoinUri::parse_for_network(&request.to_string(), net).unwrap();
        assert_eq!(parsed.network, Some(net));
        assert_eq!(parsed.amount, request.amount);
        assert_eq!(parsed.address, request.address);
        assert_eq!(parsed.label, request.label);
    }
}

#[cfg(feature = "bitcoin")]
#[test]
fn bitcoin_transaction_bytes_and_json() {
    use outscript::{BtcAmount, BtcTx, BtcTxInput, BtcTxOutput};
    for (i, txid, units, _) in cases() {
        let script = vec![i; i as usize];
        let witnesses = if i % 2 == 0 {
            vec![]
        } else {
            vec![vec![], script.clone()]
        };
        let tx = BtcTx {
            version: 2,
            inputs: vec![BtcTxInput {
                txid,
                vout: i.into(),
                sequence: !(i as u32),
                script: script.clone(),
                witnesses,
            }],
            outputs: vec![BtcTxOutput {
                amount: BtcAmount(units),
                n: 0,
                script,
            }],
            locktime: units as u32,
        };
        let wire = tx.bytes();
        let parsed = BtcTx::from_bytes(&wire).unwrap();
        assert_eq!(parsed.bytes(), wire);
        assert_eq!(parsed.hash(), tx.hash());
        assert_eq!(parsed.with_raw(|raw| raw.txid()), tx.hash());
        assert!(BtcTx::from_bytes(&wire[..wire.len() - 1]).is_err());
        #[cfg(feature = "serde")]
        {
            let json = serde_json::to_vec(&tx).unwrap();
            assert_eq!(
                serde_json::from_slice::<BtcTx>(&json).unwrap().bytes(),
                wire
            );
        }
    }
}

#[cfg(feature = "solana")]
#[test]
fn solana_token_amounts_at_every_precision() {
    use outscript::uri::SolanaUri;
    for (decimals, recipient, units, label) in cases() {
        let mut request = SolanaUri::new(recipient);
        request.spl_token = Some(dsha256(&recipient));
        request.label = Some(label);
        request.references = vec![recipient, [decimals; 32]];
        request.set_amount_units(units, decimals);
        let parsed = SolanaUri::parse(&request.to_string()).unwrap();
        assert_eq!(parsed.amount_units(decimals).unwrap(), Some(units));
        assert_eq!(parsed, request);
    }
}

#[cfg(feature = "evm")]
#[test]
fn nested_calls_in_unsigned_signing_payloads() {
    use outscript::{AbiValue::*, EvmTx, decode_evm_call, evm_call};
    let signature = "submit((uint64,string,bytes)[],bool[2])";
    for (i, bytes, units, label) in cases() {
        let entry = Tuple(vec![
            Uint(units.into()),
            Str(label),
            Bytes(vec![i; i as usize]),
        ]);
        let args = [
            Array(vec![entry; (i % 5).into()]),
            Array(vec![Bool(i % 2 == 0), Bool(true)]),
        ];
        let data = evm_call(signature, &args).unwrap();
        let to = format!("0x{}", hex::encode(&bytes[..20]));
        let chain = u64::from(i) + 1;
        let tx = if i % 2 == 0 {
            EvmTx::legacy(chain, units, &to, units, 50_000, 42u64)
        } else {
            EvmTx::eip1559(chain, units, &to, units, 50_000, 42u64, 2u64)
        }
        .with_data(data);
        let encoded = tx.sign_bytes().unwrap();
        let parsed = EvmTx::from_bytes(&encoded).unwrap();
        assert_eq!(parsed.chain_id, chain);
        assert_eq!(parsed.to_bytes().unwrap(), encoded);
        assert_eq!(decode_evm_call(signature, &parsed.data).unwrap(), args);
    }
}

#[cfg(feature = "zcash")]
#[test]
fn indexed_zcash_requests() {
    use outscript::{
        encode_address_to_slice,
        uri::{ZcashPayment, ZcashUri},
    };
    for (i, bytes, units, label) in cases() {
        let script = [&[0xa9, 20][..], &bytes[..20], &[0x87]].concat();
        let net = if i % 2 == 0 { "zcash" } else { "zcash-testnet" };
        let mut buf = [0; 40];
        let n = encode_address_to_slice("p2sh", &script, net, &mut buf).unwrap();
        let mut p = ZcashPayment::new(std::str::from_utf8(&buf[..n]).unwrap());
        p.amount = Some(units % 2_100_000_000_000_001);
        p.message = Some(label);
        let request = ZcashUri::new(vec![p; 1 + usize::from(i % 4)]);
        assert_eq!(request.check().unwrap(), net);
        let parsed = ZcashUri::parse_for_network(&request.to_string(), net).unwrap();
        assert_eq!(parsed.payments, request.payments);
    }
}

#[cfg(feature = "monero")]
#[test]
fn monero_payment_ids_and_subaddresses() {
    use outscript::{
        monero::{AccountKeys, Network, SubaddressIndex},
        uri::MoneroUri,
    };
    let keys = AccountKeys::from_seed(&[1; 32]).unwrap();
    for network in [Network::Mainnet, Network::Testnet, Network::Stagenet] {
        let main = keys.address(network);
        let sub = keys.subaddress(network, SubaddressIndex::new(1, 2));
        for (i, bytes, units, label) in cases().step_by(17) {
            let address = match i % 3 {
                0 => main,
                1 => sub,
                _ => main.with_payment_id(units.to_le_bytes()).unwrap(),
            };
            let mut request = MoneroUri::new(address);
            if address == main {
                request.payment_id = Some(bytes);
            }
            request.amount = Some(units);
            request.recipient_name = Some(label);
            assert_eq!(MoneroUri::parse(&request.to_string()).unwrap(), request);
        }
    }
}

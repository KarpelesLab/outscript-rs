//! Payment URI tests, on the examples of each specification.

use super::*;

#[test]
fn decimals() {
    use DecimalSyntax::{Loose, Strict};
    assert_eq!(parse_decimal("20.3", 8, Loose), Ok(2_030_000_000));
    assert_eq!(parse_decimal("50", 8, Loose), Ok(5_000_000_000));
    assert_eq!(parse_decimal("5.", 8, Loose), Ok(500_000_000));
    assert_eq!(parse_decimal(".5", 8, Loose), Ok(50_000_000));
    assert_eq!(parse_decimal(".5", 8, Strict), Err(Error::InvalidAmount));
    assert_eq!(parse_decimal("5.", 8, Strict), Err(Error::InvalidAmount));
    assert_eq!(parse_decimal("", 8, Loose), Err(Error::InvalidAmount));
    assert_eq!(parse_decimal(".", 8, Loose), Err(Error::InvalidAmount));
    assert_eq!(parse_decimal("-1", 8, Loose), Err(Error::InvalidAmount));
    assert_eq!(parse_decimal("+1", 8, Loose), Err(Error::InvalidAmount));
    assert_eq!(parse_decimal("1e3", 8, Loose), Err(Error::InvalidAmount));
    assert_eq!(
        parse_decimal("50,000.00", 8, Loose),
        Err(Error::InvalidAmount)
    );
    assert_eq!(
        parse_decimal("0.123456789", 8, Loose),
        Err(Error::TooManyDecimals)
    );
    assert_eq!(
        parse_decimal("184467440737.09551616", 8, Loose),
        Err(Error::Overflow)
    );
    for (units, text) in [
        (2_030_000_000, "20.3"),
        (5_000_000_000, "50"),
        (0, "0"),
        (1, "0.00000001"),
    ] {
        let mut s = String::new();
        write_decimal(&mut s, units, 8).unwrap();
        assert_eq!(s, text);
    }
}

#[test]
fn percent_encoding() {
    assert_eq!(percent_decode("foo%20bar%2fbaz").unwrap(), "foo bar/baz");
    assert_eq!(percent_decode("a+b").unwrap(), "a+b");
    assert_eq!(percent_decode("%E2%9C%A8").unwrap(), "\u{2728}");
    assert_eq!(percent_decode("foo%2x"), Err(Error::InvalidData));
    assert_eq!(percent_decode("foo%"), Err(Error::InvalidData));
    assert_eq!(percent_decode("%ff"), Err(Error::InvalidData));
    let mut s = String::new();
    percent_encode(&mut s, "a b&c=d/\u{2728}~-._").unwrap();
    assert_eq!(s, "a%20b%26c%3Dd%2F%E2%9C%A8~-._");
}

#[cfg(feature = "zcash")]
#[test]
fn base64url() {
    for data in [
        &b""[..],
        b"f",
        b"fo",
        b"foo",
        b"foob",
        b"fooba",
        b"\xfb\xff",
    ] {
        let mut s = String::new();
        base64url_encode(&mut s, data).unwrap();
        assert!(!s.contains(['=', '+', '/']));
        assert_eq!(base64url_decode(&s).unwrap(), data);
    }
    let mut s = String::new();
    base64url_encode(&mut s, b"\xfb\xff").unwrap();
    assert_eq!(s, "-_8");
    assert_eq!(base64url_decode("+_8"), Err(Error::InvalidData));
    assert_eq!(base64url_decode("Zm9v="), Err(Error::InvalidData));
    assert_eq!(base64url_decode("Zm9vY"), Err(Error::InvalidData));
}

/// BIP-21 (bitcoin/bips b3a069464a8879dd858c392a788c9d19a9f7a075,
/// bip-0021.mediawiki) and BIP-321 (bitcoin/bips
/// 644e484d4a8376cb8ba564a449999148aaaaf8f5, bip-0321.mediawiki), section
/// "Examples".
#[cfg(feature = "bitcoin")]
mod bitcoin {
    use super::*;
    use crate::BtcAmount;

    /// The examples' address, which has a bad checksum on purpose ("The
    /// addresses used in these examples are intentionally invalid").
    const ADDR: &str = "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W";

    /// The valid examples of BIP-321 (those of BIP-21 are among them), all
    /// in canonical form: they print back as they are.
    const VALID: [&str; 14] = [
        "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W",
        "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?label=Luke-Jr",
        "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=20.3&label=Luke-Jr",
        "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=50&label=Luke-Jr&message=Donation%20for%20project%20xyz",
        "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?lightning=lnbc420bogusinvoice",
        "bitcoin:?lightning=lnbc420bogusinvoice",
        "bitcoin:?lno=lno1bogusoffer",
        "bitcoin:?lno=lno1bogusoffer&sp=sp1qsilentpayment",
        "bitcoin:?sp=sp1qsilentpayment",
        "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?sp=sp1qsilentpayment",
        "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?somethingyoudontunderstand=50&somethingelseyoudontget=999",
        "bitcoin:?bc=bc1qufgy354j3kmvuch987xe4s40836x3h0lg8f5nq&bc=bc1p5swkugezn97763tl0yty6556856uug0q6jflljvep9m4p7339x5qzyrh4q",
        "bitcoin:?tb=tb1qghfhmd4zh7ncpmxl3qzhmq566jk8ckq4gafnmq",
        "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?pop=initiatingapp%3A",
    ];

    #[test]
    fn spec_examples_round_trip() {
        for text in VALID {
            let uri = BitcoinUri::parse_unchecked(text).unwrap();
            assert_eq!(uri.to_string(), text);
        }
    }

    #[test]
    fn spec_examples_fields() {
        let uri = BitcoinUri::parse_unchecked(VALID[3]).unwrap();
        assert_eq!(uri.scheme, "bitcoin");
        assert_eq!(uri.address.as_deref(), Some(ADDR));
        assert_eq!(uri.amount, Some(BtcAmount(5_000_000_000)));
        assert_eq!(uri.label.as_deref(), Some("Luke-Jr"));
        assert_eq!(uri.message.as_deref(), Some("Donation for project xyz"));

        let uri = BitcoinUri::parse_unchecked(VALID[2]).unwrap();
        assert_eq!(uri.amount, Some(BtcAmount(2_030_000_000)));

        let uri = BitcoinUri::parse_unchecked(VALID[7]).unwrap();
        assert_eq!(uri.address, None);
        assert_eq!(uri.lno, ["lno1bogusoffer"]);
        assert_eq!(uri.sp, ["sp1qsilentpayment"]);

        let uri = BitcoinUri::parse_unchecked(VALID[10]).unwrap();
        assert_eq!(
            uri.params,
            [
                ("somethingyoudontunderstand".into(), "50".into()),
                ("somethingelseyoudontget".into(), "999".into())
            ]
        );
    }

    #[test]
    fn spec_addresses_are_invalid() {
        // "The addresses used in these examples are intentionally invalid":
        // the base58 one and the segwit ones (also in upper case) all fail
        // their checksum, so only the syntax of the examples is checked
        // above
        assert_eq!(BitcoinUri::parse(VALID[0]), Err(Error::InvalidAddress));
        assert!(BitcoinUri::parse(VALID[11]).is_err());
        assert!(BitcoinUri::parse(VALID[12]).is_err());
        // the instructions alone are not decoded
        assert_eq!(BitcoinUri::parse(VALID[5]).unwrap().network, None);

        // "Many QR codes utilize all-uppercase URIs, which should be
        // handled fine"
        for text in [
            "BITCOIN:BC1QUFGY354J3KMVUCH987XE4S40836X3H0LG8F5NQ?BC=BC1P5SWKUGEZN97763TL0YTY6556856UUG0Q6JFLLJVEP9M4P7339X5QZYRH4Q",
            "BITCOIN:?BC=BC1QUFGY354J3KMVUCH987XE4S40836X3H0LG8F5NQ&BC=BC1P5SWKUGEZN97763TL0YTY6556856UUG0Q6JFLLJVEP9M4P7339X5QZYRH4Q",
        ] {
            let uri = BitcoinUri::parse_unchecked(text).unwrap();
            assert_eq!(uri.scheme, "bitcoin");
            assert_eq!(uri.segwit.last().unwrap().0, "bc");
            assert!(BitcoinUri::parse(text).is_err());
        }
    }

    /// Checked parsing, on valid addresses: BIP-173's test vectors
    /// (bitcoin/bips, bip-0173.mediawiki, "Test vectors") and BIP-350's
    /// (bip-0350.mediawiki), in the forms of the BIP-321 examples.
    #[test]
    fn checked_segwit_instructions() {
        let p2wpkh = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4";
        let p2tr = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
        let p2wsh_test = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7";

        let uri = BitcoinUri::parse(&format!(
            "BITCOIN:{p2wpkh}?BC={}",
            p2tr.to_ascii_uppercase()
        ))
        .unwrap();
        assert_eq!(uri.network, Some("bitcoin"));
        assert_eq!(uri.segwit, [("bc".into(), p2tr.to_ascii_uppercase())]);

        let uri = BitcoinUri::parse(&format!("bitcoin:?bc={p2wpkh}&bc={p2tr}")).unwrap();
        assert_eq!(uri.network, Some("bitcoin"));
        assert_eq!(uri.segwit.len(), 2);

        let uri = BitcoinUri::parse(&format!("bitcoin:?tb={p2wsh_test}")).unwrap();
        assert_eq!(uri.network, Some("bitcoin-testnet"));
        let uri = BitcoinUri::parse(&format!("bitcoin:{p2wsh_test}")).unwrap();
        assert_eq!(uri.network, Some("bitcoin-testnet"));

        // Each address is valid on its own, but the alternatives disagree.
        for mixed in [
            format!("bitcoin:{p2wpkh}?tb={p2wsh_test}"),
            format!("bitcoin:?tb={p2wsh_test}&bc={p2tr}"),
            "bitcoin:?bc=東".into(),
        ] {
            assert_eq!(BitcoinUri::parse(&mixed), Err(Error::NetworkMismatch));
        }
        assert_eq!(uri.check_network("bitcoin"), Err(Error::NetworkMismatch));
        assert_eq!(uri.check_network("bogus"), Err(Error::UnsupportedNetwork));
        let base58 = crate::encode_base58_addr(0x6f, &[7; 20]);
        let text = format!("bitcoin:{base58}");
        let regtest = BitcoinUri::parse_for_network(&text, "bitcoin-regtest").unwrap();
        assert_eq!(regtest.network, Some("bitcoin-regtest"));
        let bcrt = crate::bech32::segwit_addr_encode("bcrt", 0, &[2; 20]).unwrap();
        let text = format!("{text}?bcrt={bcrt}");
        assert_eq!(
            BitcoinUri::parse(&text).unwrap().network,
            Some("bitcoin-regtest")
        );
        assert_eq!(
            BitcoinUri::parse_for_network(&text, "bitcoin-testnet"),
            Err(Error::NetworkMismatch)
        );

        // a testnet address under bc=, a mainnet one under tb=
        assert_eq!(
            BitcoinUri::parse(&format!("bitcoin:?bc={p2wsh_test}")),
            Err(Error::NetworkMismatch)
        );
        assert_eq!(
            BitcoinUri::parse(&format!("bitcoin:?tb={p2tr}")),
            Err(Error::NetworkMismatch)
        );
    }

    #[test]
    fn spec_invalid_examples() {
        let cases = [
            // BIP-21 and BIP-321: an unknown req- parameter
            (
                "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?req-somethingyoudontunderstand=50&req-somethingelseyoudontget=999",
                Error::UnsupportedField,
            ),
            // BIP-321 "Invalid URIs"
            (
                "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?label=Luke-Jr&label=Matt",
                Error::DuplicateKey,
            ),
            (
                "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=42&amount=10",
                Error::DuplicateKey,
            ),
            (
                "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=42&amount=42",
                Error::DuplicateKey,
            ),
            (
                "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?pop=callback%3a&req-pop=callback%3a",
                Error::DuplicateKey,
            ),
            (
                "bitcoin:?bc=tb1qghfhmd4zh7ncpmxl3qzhmq566jk8ckq4gafnmq",
                Error::NetworkMismatch,
            ),
            // BIP-21: "amount=50,000.00 is invalid"
            (
                "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=50,000.00",
                Error::InvalidAmount,
            ),
        ];
        for (text, err) in cases {
            assert_eq!(BitcoinUri::parse_unchecked(text), Err(err), "{text}");
        }
    }

    #[test]
    fn spec_proof_of_payment() {
        // BIP-321 "Proof of Payment"
        let uri = BitcoinUri::parse_unchecked(
            "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?pop=initiatingapp%3a",
        )
        .unwrap();
        assert_eq!(
            uri.pop_callback("onchain", "$HEX_ENCODED_TRANSACTION")
                .unwrap(),
            "initiatingapp:onchain=$HEX_ENCODED_TRANSACTION"
        );
        let uri = BitcoinUri::parse_unchecked(
            "bitcoin:?lightning=lnbc420bogusinvoice&pop=callbackuri%3abody%3fpop=",
        )
        .unwrap();
        assert_eq!(
            uri.pop_callback("lightning", "$HEX_ENCODED_PAYMENT_PREIMAGE")
                .unwrap(),
            "callbackuri:body?pop=lightning=$HEX_ENCODED_PAYMENT_PREIMAGE"
        );
        let uri = BitcoinUri::parse_unchecked(
            "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?lightning=lnbc420bogusinvoice&pop=app%3a%3f",
        )
        .unwrap();
        assert_eq!(
            uri.pop_callback("onchain", "$HEX_ENCODED_TRANSACTION")
                .unwrap(),
            "app:?onchain=$HEX_ENCODED_TRANSACTION"
        );
        assert_eq!(
            uri.pop_callback("lightning", "$HEX_ENCODED_PAYMENT_PREIMAGE")
                .unwrap(),
            "app:?lightning=$HEX_ENCODED_PAYMENT_PREIMAGE"
        );
        let uri = BitcoinUri::parse_unchecked(
            "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?pop=https%3aiwantyouripaddress.com",
        )
        .unwrap();
        assert!(!uri.pop_required);
        assert_eq!(uri.pop_callback("onchain", "00"), None);
        let uri = BitcoinUri::parse_unchecked(
            "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?req-pop=https%3aevilwebsite.com",
        )
        .unwrap();
        assert!(uri.pop_required);
        assert_eq!(uri.pop_callback("onchain", "00"), None);
    }

    #[test]
    fn syntax() {
        // no address and no instruction
        assert_eq!(
            BitcoinUri::parse_unchecked("bitcoin:"),
            Err(Error::EmptyAddress)
        );
        assert_eq!(
            BitcoinUri::parse_unchecked("bitcoin:?amount=1"),
            Err(Error::EmptyAddress)
        );
        assert_eq!(
            BitcoinUri::parse_unchecked("ethereum:0x00"),
            Err(Error::UnsupportedNetwork)
        );
        assert_eq!(
            BitcoinUri::parse_unchecked("bitcoin://175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"),
            Err(Error::InvalidAddress)
        );
        assert_eq!(
            BitcoinUri::parse_unchecked("bitcoin:1abc?label=%zz"),
            Err(Error::InvalidData)
        );
        assert_eq!(
            BitcoinUri::parse_unchecked("bitcoin:1abc?amount"),
            Err(Error::InvalidData)
        );
        // BIP-321: keys are case-insensitive
        let uri = BitcoinUri::parse_unchecked("bitcoin:1abc?AMOUNT=1&Label=x").unwrap();
        assert_eq!(uri.amount, Some(BtcAmount(100_000_000)));
        assert_eq!(uri.label.as_deref(), Some("x"));
        // a `+` is not a space
        let uri = BitcoinUri::parse_unchecked("bitcoin:1abc?message=a+b").unwrap();
        assert_eq!(uri.message.as_deref(), Some("a+b"));
    }

    #[test]
    fn other_networks() {
        // addresses of the crate's address tests
        let ltc = "LWFvvfLCSpdSXzXgb6wUfwkfv6QDipAzJc";
        let uri = BitcoinUri::parse(&format!("litecoin:{ltc}?amount=1.5")).unwrap();
        assert_eq!(uri.network, Some("litecoin"));
        assert_eq!(uri.amount, Some(BtcAmount(150_000_000)));
        assert!(BitcoinUri::parse(&format!("bitcoin:{ltc}")).is_err());
        assert!(BitcoinUri::parse(&format!("dogecoin:{ltc}")).is_err());

        let doge = "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE";
        let uri = BitcoinUri::parse(&format!("DOGECOIN:{doge}")).unwrap();
        assert_eq!(uri.network, Some("dogecoin"));
        assert_eq!(uri.to_string(), format!("dogecoin:{doge}"));

        let dash = crate::encode_base58_addr(0x4c, &[0x11; 20]);
        let uri = BitcoinUri::parse(&format!("dash:{dash}?label=shop")).unwrap();
        assert_eq!(uri.network, Some("dash"));

        // CashAddr: the prefix is the scheme
        let bch = "qpusjxtjrpkyf843mmfzk78yp5qfhhcq3yv38ma5lm";
        let text = format!("bitcoincash:{bch}?amount=0.1");
        let uri = BitcoinUri::parse(&text).unwrap();
        assert_eq!(uri.network, Some("bitcoin-cash"));
        assert_eq!(uri.address.as_deref(), Some(bch));
        assert_eq!(uri.to_string(), text);
        let upper = text.to_ascii_uppercase().replace("AMOUNT", "amount");
        assert_eq!(
            BitcoinUri::parse(&upper).unwrap().network,
            Some("bitcoin-cash")
        );
        // its checksum covers the prefix: not a testnet address
        assert!(BitcoinUri::parse(&format!("bchtest:{bch}")).is_err());
        // an address given with its prefix prints without it
        let mut built = BitcoinUri::new("bitcoincash").unwrap();
        built.address = Some(format!("bitcoincash:{bch}"));
        assert_eq!(built.to_string(), format!("bitcoincash:{bch}"));
    }

    #[test]
    fn build() {
        let mut uri = BitcoinUri::new("bitcoin").unwrap();
        uri.address = Some(ADDR.into());
        uri.amount = Some(BtcAmount(2_030_000_000));
        uri.label = Some("Luke-Jr".into());
        assert_eq!(uri.to_string(), VALID[2]);
        uri.label = Some("caf\u{e9} & co=1".into());
        uri.params.push(("x y".into(), "1".into()));
        let back = BitcoinUri::parse_unchecked(&uri.to_string()).unwrap();
        assert_eq!(back, uri);
        assert_eq!(BitcoinUri::new("ethereum"), Err(Error::UnsupportedNetwork));
    }
}

/// EIP-681 (ethereum/ercs 8dd085d159cb123f545c272c0d871a5339550e79,
/// ERCS/erc-681.md), section "Semantics".
#[cfg(feature = "evm")]
mod evm {
    use super::*;
    use crate::U256;

    fn addr(hex: &str) -> [u8; 20] {
        let mut a = [0u8; 20];
        crate::hexstr::decode_to_slice(hex, &mut a).unwrap();
        a
    }

    #[test]
    fn spec_native_payment() {
        // "requesting 2.014 ETH to address 0xfb69...": the EIP writes the
        // address in mixed case that is not its EIP-55 checksum
        // (0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359, EIP-55's own
        // example), so it is refused as written, and read in lower case
        let text = "ethereum:0xfb6916095ca1df60bb79Ce92ce3ea74c37c5d359?value=2.014e18";
        assert_eq!(EvmUri::parse(text), Err(Error::BadChecksum));
        let uri = EvmUri::parse(&text.to_ascii_lowercase()).unwrap();
        assert_eq!(
            uri.target,
            EvmTarget::Address(addr("fb6916095ca1df60bb79ce92ce3ea74c37c5d359"))
        );
        assert_eq!(uri.value, Some(U256::from(2_014_000_000_000_000_000u64)));
        assert_eq!(uri.function, None);
        assert_eq!(uri.chain_id, None);
        assert!(!uri.pay);
        // numbers print as plain integers, addresses with their checksum
        assert_eq!(
            uri.to_string(),
            "ethereum:0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359?value=2014000000000000000"
        );
        assert_eq!(EvmUri::parse(&uri.to_string()).unwrap(), uri);
    }

    #[test]
    fn spec_erc20_transfer() {
        // "requesting a Unicorn to address 0x8e23..."
        let text = "ethereum:0x89205a3a3b2a69de6dbf7f01ed13b2108b2c43e7/transfer?address=0x8e23ee67d1332ad560396262c48ffbb01f93d052&uint256=1";
        let uri = EvmUri::parse(text).unwrap();
        assert_eq!(
            uri.target,
            EvmTarget::Address(addr("89205a3a3b2a69de6dbf7f01ed13b2108b2c43e7"))
        );
        assert_eq!(uri.function.as_deref(), Some("transfer"));
        let (to, amount) = uri.transfer_args().unwrap().unwrap();
        assert_eq!(
            to,
            EvmTarget::Address(addr("8e23ee67d1332ad560396262c48ffbb01f93d052"))
        );
        assert_eq!(amount, Some(U256::ONE));
        // printed with EIP-55 checksums, the same request
        let built = EvmUri::erc20_transfer(uri.target.clone(), to, U256::ONE);
        assert_eq!(EvmUri::parse(&built.to_string()).unwrap(), built);
        assert_eq!(built.to_string().to_ascii_lowercase(), text);
    }

    #[test]
    fn ens_targets_keep_their_names() {
        for name in ["pay-alice.eth", "pay-pay-alice.eth", "東京.eth", "aé.eth"] {
            let target = EvmTarget::parse(name).unwrap();
            assert_eq!(target, EvmTarget::Ens(name.into()));
            let mut request = EvmUri::native(target, U256::ONE);
            for pay in [false, true] {
                request.pay = pay;
                let parsed = EvmUri::parse(&request.to_string()).unwrap();
                assert_eq!(parsed.target, request.target);
                assert_eq!(parsed.value, request.value);
            }
        }
    }

    #[test]
    fn numbers() {
        let value = |s: &str| EvmUri::parse(&format!("ethereum:a.eth?value={s}")).map(|u| u.value);
        assert_eq!(value("1"), Ok(Some(U256::ONE)));
        assert_eq!(value("+1"), Ok(Some(U256::ONE)));
        assert_eq!(value("1e3"), Ok(Some(U256::from(1000u64))));
        assert_eq!(value("1E3"), Ok(Some(U256::from(1000u64))));
        assert_eq!(value("1.5e1"), Ok(Some(U256::from(15u64))));
        assert_eq!(value("1e"), Ok(Some(U256::ONE)));
        assert_eq!(value("0e100"), Ok(Some(U256::ZERO)));
        assert_eq!(value("2.014e2"), Err(Error::InvalidAmount));
        assert_eq!(value("1."), Err(Error::InvalidAmount));
        assert_eq!(value("-1"), Err(Error::InvalidAmount));
        assert_eq!(value("e5"), Err(Error::InvalidAmount));
        assert_eq!(value("0x10"), Err(Error::InvalidAmount));
        assert_eq!(value("1e78"), Err(Error::Overflow));
        assert_eq!(
            value("115792089237316195423570985008687907853269984665640564039457584007913129639935"),
            Ok(Some(U256::MAX))
        );
    }

    #[test]
    fn parts() {
        let uri = EvmUri::parse(
            "ethereum:pay-alice.eth@137/transfer?gas=21000&gasPrice=1e9&address=bob.eth&uint256=2.5e6&value=0",
        )
        .unwrap();
        assert!(uri.pay);
        assert_eq!(uri.target, EvmTarget::Ens("alice.eth".into()));
        assert_eq!(uri.chain_id, Some(137));
        assert_eq!(uri.gas_limit, Some(U256::from(21000u64)));
        assert_eq!(uri.gas_price, Some(U256::from(1_000_000_000u64)));
        assert_eq!(uri.value, Some(U256::ZERO));
        assert_eq!(
            uri.transfer_args().unwrap(),
            Some((
                EvmTarget::Ens("bob.eth".into()),
                Some(U256::from(2_500_000u64))
            ))
        );
        assert_eq!(
            uri.to_string(),
            "ethereum:pay-alice.eth@137/transfer?value=0&gasLimit=21000&gasPrice=1000000000&address=bob.eth&uint256=2.5e6"
        );
        assert_eq!(EvmUri::parse(&uri.to_string()).unwrap(), uri);

        // no function: no transfer
        let uri = EvmUri::parse("ethereum:alice.eth").unwrap();
        assert_eq!(uri.transfer_args(), Ok(None));
        assert_eq!(uri.value, None);
    }

    #[test]
    fn invalid() {
        let cases = [
            ("bitcoin:alice.eth", Error::UnsupportedNetwork),
            // a bad EIP-55 checksum
            (
                "ethereum:0xfb6916095ca1df60bb79Ce92ce3ea74c37c5d35A",
                Error::BadChecksum,
            ),
            // hex takes precedence over ENS: never a name
            ("ethereum:0x1234", Error::InvalidAddress),
            ("ethereum:alice", Error::InvalidAddress),
            ("ethereum:", Error::InvalidAddress),
            ("ethereum:alice.eth@", Error::InvalidData),
            ("ethereum:alice.eth@x1", Error::InvalidData),
            ("ethereum:alice.eth/", Error::InvalidData),
            ("ethereum:alice.eth?value", Error::InvalidData),
            ("ethereum:alice.eth?value=1&value=2", Error::DuplicateKey),
            ("ethereum:alice.eth?gas=1&gasLimit=2", Error::DuplicateKey),
            (
                "ethereum:t.eth/transfer?address=0x12",
                Error::InvalidAddress,
            ),
            ("ethereum:t.eth/transfer?uint256=-1", Error::InvalidAmount),
        ];
        for (text, err) in cases {
            assert_eq!(EvmUri::parse(text), Err(err), "{text}");
        }
        // signed integers may be negative
        assert!(EvmUri::parse("ethereum:t.eth/f?int256=-5").is_ok());
        // a transfer without a recipient
        let uri = EvmUri::parse("ethereum:t.eth/transfer?uint256=1").unwrap();
        assert_eq!(uri.transfer_args(), Err(Error::InvalidData));
    }
}

/// ZIP-321 (zcash/zips 7b9e678ff3eabf8514f9d0e32cfbf11b27e12696,
/// zips/zip-0321.rst), sections "Examples" and "Custom Assets".
#[cfg(feature = "zcash")]
mod zcash {
    use super::*;

    const SAPLING: &str =
        "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez";
    const TRANSPARENT: &str = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";

    const VALID_1: &str = "zcash:ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez?amount=1&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg&message=Thank%20you%20for%20your%20purchase";
    const VALID_2: &str = "zcash:?address=tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU&amount=123.456&address.1=ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez&amount.1=0.789&memo.1=VGhpcyBpcyBhIHVuaWNvZGUgbWVtbyDinKjwn6aE8J-PhvCfjok";
    // printed over several lines in the ZIP
    const VALID_3: &str = "zcash:?address=utest1qpsw0d7s6e5t7dv8x8yyw5e4v4jh8p5kux6g5v4kthh0nngwh2c5ue2x8p3wxy7qsqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq7egr7p&req-asset=AEcnAAAAAAAAAADerb7v3q2-796tvu_erb7v3q2-796tvu_erb7v3q2-7xEiM0RVZneImQCqu8zd7v8AESIzRFVmd4iZqrvM3e7_&address.1=utest1qplk9cnv5u2r0z8a3g7yyjv4x3v5h4d0nx3uq36zj2u4p6h9ty4g8r9xk2q0d2n7qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq4u3aq&req-asset.1=AJAIAwAAAAAAADerb7v3q2-796tvu_erb7v3q2-796tvu_erb7v3q2-7xEiM0RVZneImQCqu8zd7v8AESIzRFVmd4iZqrvM3e7_";

    /// The caller picks the network: ZIP-321's testnet examples pass for
    /// `zcash-testnet` and `auto` only. The mainnet address is the P2PKH
    /// address of the all-zero hash, checked in `zcash.rs`.
    #[test]
    fn caller_network() {
        for uri in [VALID_1, VALID_2] {
            for net in ["zcash-testnet", "auto"] {
                let parsed = ZcashUri::parse_for_network(uri, net).unwrap();
                assert_eq!(parsed.network, Some("zcash-testnet"));
            }
            assert_eq!(
                ZcashUri::parse_for_network(uri, "zcash"),
                Err(Error::NetworkMismatch)
            );
            assert_eq!(
                ZcashUri::parse_for_network(uri, "bitcoin"),
                Err(Error::UnsupportedNetwork)
            );
        }
        let main = "zcash:t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs?amount=1";
        let parsed = ZcashUri::parse_for_network(main, "zcash").unwrap();
        assert_eq!(parsed.network, Some("zcash"));
        assert_eq!(parsed.check_network("auto"), Ok("zcash"));
        assert_eq!(
            parsed.check_network("zcash-testnet"),
            Err(Error::NetworkMismatch)
        );
    }

    #[test]
    fn spec_single_sapling_payment() {
        let uri = ZcashUri::parse(VALID_1).unwrap();
        assert_eq!(uri.network, Some("zcash-testnet"));
        let [p] = uri.payments.as_slice() else {
            panic!("one payment")
        };
        assert_eq!(p.index, None);
        assert_eq!(p.address, SAPLING);
        assert_eq!(p.amount, Some(100_000_000));
        assert_eq!(p.memo.as_deref(), Some(&b"This is a simple memo."[..]));
        assert_eq!(p.message.as_deref(), Some("Thank you for your purchase"));
        assert_eq!(uri.to_string(), VALID_1);
    }

    #[test]
    fn spec_two_payments() {
        let uri = ZcashUri::parse(VALID_2).unwrap();
        assert_eq!(uri.network, Some("zcash-testnet"));
        let [p0, p1] = uri.payments.as_slice() else {
            panic!("two payments")
        };
        assert_eq!((p0.index, p0.address.as_str()), (None, TRANSPARENT));
        assert_eq!(p0.amount, Some(12_345_600_000));
        assert_eq!((p1.index, p1.address.as_str()), (Some(1), SAPLING));
        assert_eq!(p1.amount, Some(78_900_000));
        assert_eq!(
            p1.memo.as_deref(),
            Some("This is a unicode memo \u{2728}\u{1f984}\u{1f3c6}\u{1f389}".as_bytes())
        );
        assert_eq!(uri.to_string(), VALID_2);
    }

    #[test]
    fn spec_custom_assets() {
        let uri = ZcashUri::parse_unchecked(VALID_3).unwrap();
        assert_eq!(uri.to_string().len(), VALID_3.len());
        let [p0, p1] = uri.payments.as_slice() else {
            panic!("two payments")
        };
        assert_eq!(p0.amount, None);
        // "the first requests 10 055 minimal units", of the asset id
        // 0000deadbeef...eeff given in "Custom Assets"
        let (amount, id) = p0.asset_v0().unwrap();
        assert_eq!(amount, 10055);
        let mut want = [0u8; 66];
        crate::hexstr::decode_to_slice(
            "0000deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\
             11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff",
            &mut want,
        )
        .unwrap();
        assert_eq!(id, want);
        // The second value is 99 characters, 74 bytes with two bits over:
        // it does not decode to the 250 000 units and 66-byte id the text
        // describes, so only its version byte is checked.
        assert_eq!(p1.asset.as_ref().unwrap()[0], 0);
        assert_eq!(p1.asset.as_ref().unwrap().len(), 74);
        // The unified addresses of the example are placeholders.
        assert!(ZcashUri::parse(VALID_3).is_err());
    }

    #[test]
    fn spec_invalid_examples() {
        let cases = [
            // missing a payment address with empty paramindex
            (
                "zcash:?amount=3491405.05201255&address.1=ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez&amount.1=5740296.87793245",
                Error::EmptyAddress,
            ),
            // missing address.1=
            (
                "zcash:?address=tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU&amount=1&amount.1=2&address.2=ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez",
                Error::EmptyAddress,
            ),
            // leading 0s are forbidden in paramindex
            (
                "zcash:?address.0=ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez&amount.0=2",
                Error::InvalidData,
            ),
            // duplicate amount= or amount.1= fields
            (
                "zcash:?amount=1.234&amount=2.345&address=tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU",
                Error::DuplicateKey,
            ),
            (
                "zcash:?amount.1=1.234&amount.1=2.345&address.1=tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU",
                Error::DuplicateKey,
            ),
            // percent encoding only in qchar productions
            (
                "zcash:tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU?amount=1%30",
                Error::InvalidAmount,
            ),
            (
                "zcash:tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU?%61mount=1",
                Error::InvalidData,
            ),
            (
                "zcash:%74mEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU?amount=1",
                Error::InvalidAddress,
            ),
            // no authority component
            (
                "zcash://tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU?amount=1",
                Error::InvalidAddress,
            ),
            // a Sapling address with req-asset, bad base64url, and amount
            // with req-asset (printed over several lines in the ZIP)
            (
                "zcash:?address=ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez&amount=5&req-asset=not@valid!chars",
                Error::InvalidData,
            ),
        ];
        for (text, err) in cases {
            assert_eq!(ZcashUri::parse_unchecked(text), Err(err), "{text}");
        }
    }

    #[test]
    fn spec_amounts() {
        // "ZEC Transfer Amount"
        let amount = |a: &str| {
            ZcashUri::parse_unchecked(&format!("zcash:{TRANSPARENT}?amount={a}"))
                .map(|u| u.payments[0].amount)
        };
        for a in ["50.00", "50", "050"] {
            assert_eq!(amount(a), Ok(Some(5_000_000_000)), "{a}");
        }
        for a in ["0.5", "00.500"] {
            assert_eq!(amount(a), Ok(Some(50_000_000)), "{a}");
        }
        for a in ["50,000.00", "50,00", "50.", ".5", "0.123456789"] {
            assert!(amount(a).is_err(), "{a}");
        }
        // "The amount MUST NOT be greater than 21000000 ZEC"
        assert_eq!(amount("21000000"), Ok(Some(2_100_000_000_000_000)));
        assert_eq!(amount("21000000.00000001"), Err(Error::TooLarge));
    }

    #[test]
    fn rules() {
        // "Parsers MUST consider the entire URI invalid if the address
        // associated with the same paramindex does not permit the use of
        // memos (i.e. it is a transparent address)."
        assert_eq!(
            ZcashUri::parse_unchecked(&format!("zcash:{TRANSPARENT}?memo=AAAA")),
            Err(Error::InvalidData)
        );
        // the decoded memo must not exceed 512 bytes
        let mut memo = String::new();
        base64url_encode(&mut memo, &[7; 513]).unwrap();
        assert_eq!(
            ZcashUri::parse_unchecked(&format!("zcash:{SAPLING}?memo={memo}")),
            Err(Error::TooLarge)
        );
        // unknown req- parameters make the URI invalid; others are kept
        assert_eq!(
            ZcashUri::parse_unchecked(&format!("zcash:{SAPLING}?req-foo=1")),
            Err(Error::UnsupportedField)
        );
        let uri = ZcashUri::parse_unchecked(&format!("zcash:{SAPLING}?foo=a%20b&bar")).unwrap();
        assert_eq!(
            uri.payments[0].params,
            [("foo".into(), "a b".into()), ("bar".into(), "".into())]
        );
        // the path address is address=
        assert_eq!(
            ZcashUri::parse_unchecked(&format!("zcash:{SAPLING}?address={SAPLING}")),
            Err(Error::DuplicateKey)
        );
        // keys are case-sensitive
        assert_eq!(
            ZcashUri::parse_unchecked(&format!("zcash:{SAPLING}?AMOUNT=1")),
            Ok(ZcashUri::parse_unchecked(&format!("zcash:{SAPLING}?AMOUNT=1")).unwrap())
        );
        assert_eq!(
            ZcashUri::parse_unchecked(&format!("zcash:{SAPLING}?AMOUNT=1"))
                .unwrap()
                .payments[0]
                .amount,
            None
        );
        // no payment
        assert_eq!(ZcashUri::parse_unchecked("zcash:"), Err(Error::NoOutputs));
        assert_eq!(ZcashUri::parse_unchecked("zcash:?"), Err(Error::NoOutputs));
        // Sprout addresses are not supported
        assert_eq!(
            ZcashUri::parse_unchecked("zcash:zcabc"),
            Err(Error::UnsupportedAddressVersion(b'z'))
        );
        // a ZSA payment must go to a unified address
        assert_eq!(
            ZcashUri::parse_unchecked(&format!("zcash:{SAPLING}?req-asset=AA")),
            Err(Error::InvalidAddress)
        );
        // mainnet and testnet together
        let mut buf = [0u8; 64];
        let n = crate::zcash::encode_to_slice(false, &[0; 20], "zcash", &mut buf).unwrap();
        let mainnet = core::str::from_utf8(&buf[..n]).unwrap();
        let uri = ZcashUri::parse(&format!("zcash:{mainnet}")).unwrap();
        assert_eq!(uri.network, Some("zcash"));
        let uri =
            ZcashUri::parse_unchecked(&format!("zcash:?address={TRANSPARENT}&address.1={mainnet}"))
                .unwrap();
        assert_eq!(uri.check(), Err(Error::NetworkMismatch));
    }

    #[test]
    fn check_built_payments() {
        let mut p = ZcashPayment::new(TRANSPARENT);
        let check = |p: &ZcashPayment| ZcashUri::new(vec![p.clone()]).check();
        p.memo = Some(vec![]);
        assert_eq!(check(&p), Err(Error::InvalidData));
        p.address = SAPLING.into();
        p.memo = Some(vec![0; 513]);
        assert_eq!(check(&p), Err(Error::TooLarge));
        p.memo = None;
        p.amount = Some(2_100_000_000_000_001);
        assert_eq!(check(&p), Err(Error::TooLarge));
        p.amount = Some(1);
        p.asset = Some(vec![0]);
        assert_eq!(check(&p), Err(Error::InvalidData));
        p.amount = None;
        assert_eq!(check(&p), Err(Error::InvalidAddress));
        p.asset = None;
        for (name, error) in [
            ("memo", Error::DuplicateKey),
            ("amount", Error::DuplicateKey),
            ("req-asset", Error::DuplicateKey),
            ("req-custom", Error::UnsupportedField),
            ("custom.1", Error::InvalidData),
            ("x&label", Error::InvalidData),
        ] {
            p.params = vec![(name.into(), "1".into())];
            assert_eq!(check(&p), Err(error));
        }
        p.params = vec![("custom".into(), "a&b".into()); 2];
        assert_eq!(check(&p), Err(Error::DuplicateKey));
        p.params.pop();
        p.memo = Some(vec![0; 512]);
        p.amount = Some(2_100_000_000_000_000);
        assert_eq!(check(&p), Ok("zcash-testnet"));
        let uri = ZcashUri::new(vec![p]);
        assert_eq!(
            ZcashUri::parse(&uri.to_string()).unwrap().payments,
            uri.payments
        );
    }

    #[test]
    fn build() {
        let payment = ZcashPayment::new(TRANSPARENT);
        let mut reserved = payment.clone();
        reserved.index = Some(1);
        let mut multi = ZcashUri::new(vec![payment.clone(), payment, reserved]);
        assert_eq!(multi.payments[1].index, Some(2));
        assert_eq!(multi.check(), Ok("zcash-testnet"));
        assert_eq!(
            ZcashUri::parse(&multi.to_string()).unwrap().payments.len(),
            3
        );
        multi.payments[1].index = Some(1);
        assert_eq!(multi.check(), Err(Error::DuplicateKey));
        multi.payments[1].index = Some(0);
        assert_eq!(multi.check(), Err(Error::InvalidData));

        let mut a = ZcashPayment::new(TRANSPARENT);
        a.amount = Some(12_345_600_000);
        let mut b = ZcashPayment::new(SAPLING);
        b.index = Some(1);
        b.amount = Some(78_900_000);
        b.memo = Some("This is a unicode memo \u{2728}\u{1f984}\u{1f3c6}\u{1f389}".into());
        let uri = ZcashUri::new(vec![a, b]);
        assert_eq!(uri.to_string(), VALID_2);
    }
}

/// The Monero wallet's URI tests (monero-project/monero
/// f7d27f05dd34808252da23bc23ee341ecd4c9505, tests/unit_tests/uri.cpp), for
/// `wallet2::parse_uri` and `make_uri` (src/wallet/wallet2.cpp at
/// c45b5b8112f7f276f3f1161ce44ae7d07ddf2d42).
#[cfg(feature = "monero")]
mod monero {
    use super::*;
    use crate::monero::{AddressKind, Network};

    const ADDRESS: &str = "9tTLtauaEKSj7xoVXytVH32R1pLZBk4VV4mZFGEh4wkXhDWqw1soPyf3fGixf1kni31VznEZkWNEza9d5TvjWwq5PaohYHC";
    const INTEGRATED: &str = "A4A1uPj4qaxj7xoVXytVH32R1pLZBk4VV4mZFGEh4wkXhDWqw1soPyf3fGixf1kni31VznEZkWNEza9d5TvjWwq5acaPMJfMbn3ReTsBpp";

    fn parse(query: &str) -> Result<MoneroUri, Error> {
        MoneroUri::parse(&format!("monero:{ADDRESS}{query}"))
    }

    #[test]
    fn wallet_rejects() {
        for text in [
            "",
            "monero",
            "http://foo",
            " monero:",
            "monero:",
            "monero:?",
            "monero:44444",
        ] {
            assert!(MoneroUri::parse(text).is_err(), "{text:?}");
        }
        for query in [
            // parameter_without_inter
            "&amount=1",
            "?amount",
            "?tx_amount=",
            "?tx_amount=-1",
            "?tx_amount=alphanumeric",
            "?tx_amount=1&tx_amount=1",
            "?tx_payment_id=",
            "?tx_payment_id=1234567890",
            "?tx_payment_id=1234567890123456",
        ] {
            assert!(parse(query).is_err(), "{query}");
        }
        // payment_id_with_integrated_address
        assert!(
            MoneroUri::parse(&format!(
                "monero:{INTEGRATED}?tx_payment_id=1234567890123456"
            ))
            .is_err()
        );
    }

    #[test]
    fn wallet_accepts() {
        let uri = parse("").unwrap();
        assert_eq!(uri.address.to_string(), ADDRESS);
        assert_eq!(uri.network(), Network::Testnet);
        assert_eq!(
            (
                uri.amount,
                uri.payment_id,
                &uri.description,
                &uri.recipient_name
            ),
            (None, None, &None, &None)
        );
        assert!(uri.params.is_empty());

        // "included payment id: <f612cac0b6cb1cda>"
        let uri = MoneroUri::parse(&format!("monero:{INTEGRATED}")).unwrap();
        let mut id = [0u8; 8];
        crate::hexstr::decode_to_slice("f612cac0b6cb1cda", &mut id).unwrap();
        assert_eq!(uri.address.kind, AddressKind::Integrated(id));

        let uri = parse("?unknown=1").unwrap();
        assert_eq!(uri.params, [("unknown".into(), "1".into())]);
        let uri = parse("?tx_amount=1&unknown=1&tx_description=desc&foo=bar").unwrap();
        assert_eq!(
            uri.params,
            [("unknown".into(), "1".into()), ("foo".into(), "bar".into())]
        );
        assert_eq!(uri.amount, Some(1_000_000_000_000));

        let uri = parse(
            "?tx_payment_id=1234567890123456789012345678901234567890123456789012345678901234",
        )
        .unwrap();
        let mut id = [0u8; 32];
        crate::hexstr::decode_to_slice(
            "1234567890123456789012345678901234567890123456789012345678901234",
            &mut id,
        )
        .unwrap();
        assert_eq!(uri.payment_id, Some(id));

        let description = |q: &str| parse(q).unwrap().description.unwrap();
        let name = |q: &str| parse(q).unwrap().recipient_name.unwrap();
        assert_eq!(description("?tx_description="), "");
        assert_eq!(name("?recipient_name="), "");
        assert_eq!(description("?tx_description=foo"), "foo");
        assert_eq!(name("?recipient_name=foo"), "foo");
        assert_eq!(description("?tx_description=foo%20bar"), "foo bar");
        assert_eq!(description("?tx_description=foo%2x"), "foo%2x");
        assert_eq!(description("?tx_description=foo%2"), "foo%2");
        assert_eq!(description("?tx_description=foo%"), "foo%");
        assert_eq!(description("?tx_description=foo%2020"), "foo 20");
    }

    #[test]
    fn wallet_make_uri() {
        // make_uri_encodes_equals
        let mut uri = MoneroUri::new(ADDRESS.parse().unwrap());
        uri.description = Some("key=value".into());
        uri.recipient_name = Some("name=value".into());
        let text = uri.to_string();
        assert_eq!(
            text,
            format!("monero:{ADDRESS}?recipient_name=name%3Dvalue&tx_description=key%3Dvalue")
        );
        let back = MoneroUri::parse(&text).unwrap();
        assert_eq!(back.recipient_name.as_deref(), Some("name=value"));
        assert_eq!(back.description.as_deref(), Some("key=value"));

        // make_uri prints the amount with print_money, all 12 decimals; the
        // shortest form reads back the same
        uri.amount = Some(1_500_000_000_000);
        assert!(uri.to_string().contains("?tx_amount=1.5&"));
        assert_eq!(
            parse("?tx_amount=1.500000000000").unwrap().amount,
            uri.amount
        );
        assert_eq!(MoneroUri::parse(&uri.to_string()).unwrap(), uri);
    }
}

/// The Solana Pay specification (anza-xyz/solana-pay
/// 8e1b87c6038501197759ce51185a4aa30a45b96e,
/// typescript/packages/solana-pay/docs/src/SPEC.md), "Specification:
/// Transfer Request", "Examples".
#[cfg(feature = "solana")]
mod solana {
    use super::*;
    use crate::solana_addr::decode_solana_key;

    const SOL: &str = "solana:mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kN?amount=1&label=Michael&message=Thanks%20for%20all%20the%20fish&memo=OrderId12345";
    const USDC: &str = "solana:mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kN?amount=0.01&spl-token=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

    #[test]
    fn spec_examples() {
        let recipient = decode_solana_key("mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kN").unwrap();
        // "a transfer request for 1 SOL"
        let uri = SolanaUri::parse(SOL).unwrap();
        assert_eq!(uri.recipient, recipient);
        assert_eq!(uri.amount.as_deref(), Some("1"));
        assert_eq!(uri.lamports(), Ok(Some(1_000_000_000)));
        assert_eq!(uri.spl_token, None);
        assert_eq!(uri.label.as_deref(), Some("Michael"));
        assert_eq!(uri.message.as_deref(), Some("Thanks for all the fish"));
        assert_eq!(uri.memo.as_deref(), Some("OrderId12345"));
        assert_eq!(uri.to_string(), SOL);

        // "a transfer request for 0.01 USDC" (6 decimals)
        let uri = SolanaUri::parse(USDC).unwrap();
        assert_eq!(
            uri.spl_token,
            Some(decode_solana_key("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v").unwrap())
        );
        assert_eq!(uri.amount_units(6), Ok(Some(10_000)));
        assert_eq!(uri.amount_units(1), Err(Error::TooManyDecimals));
        assert_eq!(uri.to_string(), USDC);

        // The third example, "solana:mvines...kN&label=Michael", has a `&`
        // where the query's `?` belongs: the recipient is then not a key.
        assert!(
            SolanaUri::parse("solana:mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kN&label=Michael")
                .is_err()
        );
        let uri = SolanaUri::parse("solana:mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kN").unwrap();
        assert_eq!(uri.lamports(), Ok(None));
    }

    #[test]
    fn rules() {
        let base = "solana:mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kN";
        let amount =
            |a: &str| SolanaUri::parse(&format!("{base}?amount={a}")).map(|u| u.lamports());
        // "0 is a valid value"
        assert_eq!(amount("0"), Ok(Ok(Some(0))));
        assert_eq!(amount("0.5"), Ok(Ok(Some(500_000_000))));
        // "it must have a leading 0 before the ."; "Scientific notation is
        // prohibited"; non-negative
        for a in [".5", "1e3", "-1", "1.", ""] {
            assert!(amount(a).is_err(), "{a}");
        }
        // more decimals than SOL has: malformed for SOL
        assert_eq!(amount("0.0000000001"), Ok(Err(Error::TooManyDecimals)));
        // a single amount, several references
        assert_eq!(
            SolanaUri::parse(&format!("{base}?amount=1&amount=1")),
            Err(Error::DuplicateKey)
        );
        let r1 = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
        let uri = SolanaUri::parse(&format!(
            "{base}?reference={r1}&reference=11111111111111111111111111111111"
        ))
        .unwrap();
        assert_eq!(uri.references.len(), 2);
        assert_eq!(uri.references[1], [0; 32]);
        assert!(SolanaUri::parse(&format!("{base}?reference=abc")).is_err());
        // transaction requests are not transfer requests
        assert!(SolanaUri::parse("solana:https://example.com/solana-pay").is_err());
    }

    #[test]
    fn build() {
        let mut uri = SolanaUri::new(
            decode_solana_key("mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kN").unwrap(),
        );
        uri.set_amount_units(1_000_000_000, 9);
        uri.label = Some("Michael".into());
        uri.message = Some("Thanks for all the fish".into());
        uri.memo = Some("OrderId12345".into());
        assert_eq!(uri.to_string(), SOL);
        uri.set_amount_units(10_000, 6);
        assert_eq!(uri.amount.as_deref(), Some("0.01"));
        for decimals in [0, 9, 19, 20, 64, 255] {
            for amount in [0, 1, 10_000_000_000_000_000_000, u64::MAX] {
                uri.set_amount_units(amount, decimals);
                assert_eq!(uri.amount_units(decimals), Ok(Some(amount)));
            }
        }
        uri.set_amount_units(10_000_000_000_000_000_000, 20);
        assert_eq!(uri.amount.as_deref(), Some("0.1"));
    }

    /// "Specification: Transaction Request", "Example", and the
    /// `TransactionRequestURL` cases of `core/test/encodeURL.test.ts` at the
    /// same commit.
    #[test]
    fn transaction_requests() {
        let plain = "solana:https://example.com/solana-pay";
        let r = SolanaTransactionRequest::parse(plain).unwrap();
        assert_eq!(r.link, "https://example.com/solana-pay");
        assert_eq!(r.host(), "example.com");
        assert_eq!(r.to_string(), plain);

        let encoded = "solana:https%3A%2F%2Fexample.com%2Fsolana-pay%3Forder%3D12345";
        let r = SolanaTransactionRequest::parse(encoded).unwrap();
        assert_eq!(r.link, "https://example.com/solana-pay?order=12345");
        assert_eq!(r.to_string(), encoded);

        // encodeURL.test.ts
        let mut r = SolanaTransactionRequest::new("https://example.com").unwrap();
        r.label = Some("label".into());
        r.message = Some("message".into());
        let text = "solana:https://example.com?label=label&message=message";
        assert_eq!(r.to_string(), text);
        assert_eq!(SolanaTransactionRequest::parse(text).unwrap(), r);
        r.link = "https://example.com?query=param".into();
        let text = "solana:https%3A%2F%2Fexample.com%3Fquery%3Dparam?label=label&message=message";
        assert_eq!(r.to_string(), text);
        assert_eq!(SolanaTransactionRequest::parse(text).unwrap(), r);

        // "If the decoded value is not an absolute HTTPS URL, the wallet
        // must reject it as malformed."
        for bad in [
            "solana:http://example.com",
            "solana:https%3A%2F%2F",
            "solana:mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kN",
            "solana:https%3A%2F%2Fexample.com%ZZ",
        ] {
            assert_eq!(
                SolanaTransactionRequest::parse(bad),
                Err(Error::InvalidData),
                "{bad}"
            );
        }
        assert_eq!(
            SolanaTransactionRequest::parse("bitcoin:https://example.com"),
            Err(Error::UnsupportedNetwork)
        );

        // both forms
        for (text, transaction) in [(plain, true), (encoded, true), (SOL, false), (USDC, false)] {
            let r = SolanaPayRequest::parse(text).unwrap();
            assert_eq!(matches!(r, SolanaPayRequest::Transaction(_)), transaction);
            assert_eq!(r.to_string(), text);
        }
    }
}

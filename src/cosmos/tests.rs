//! Tests: addresses, signing and transactions against real mainnet
//! transactions and the cosmjs test fixtures.
//!
//! The mainnet transactions were read from public LCD endpoints
//! (`GET /cosmos/base/tendermint/v1beta1/blocks/{height}` for the raw bytes,
//! `GET /cosmos/tx/v1beta1/txs/{hash}` for the decoded form) of Cosmos Hub
//! (`cosmos-rest.publicnode.com`), Noble (`noble-api.polkachu.com`),
//! Osmosis (`osmosis-rest.publicnode.com`), Injective
//! (`injective-rest.publicnode.com`) and Dymension
//! (`rest.cosmos.directory/dymension`); the account numbers from
//! `GET /cosmos/auth/v1beta1/accounts/{address}`.
//!
//! The cosmjs fixtures are from cosmjs commit
//! `ec55c660ad18cca4dec8d7ab637cce9c6b5588f7`:
//! `packages/proto-signing/src/testutils.ts` (`faucet`, `testVectors`),
//! `packages/proto-signing/src/directsecp256k1wallet.spec.ts`,
//! `packages/amino/src/addresses.spec.ts` and
//! `packages/amino/src/signdoc.spec.ts`.

use super::*;
use crate::crypto::secp256k1::SecpPrivateKey;

fn hex(s: &str) -> std::vec::Vec<u8> {
    ::hex::decode(s).unwrap()
}

// --- addresses ---

#[test]
fn cosmjs_addresses() {
    // amino/src/addresses.spec.ts: pubkeyToAddress for Secp256k1.
    let mut pk = [0u8; 33];
    let n = crate::base64::decode_to_slice("AtQaCqFnshaZQp6rIkvAPyzThvCvXSDO+9AzbxVErqJP", &mut pk)
        .unwrap();
    assert_eq!(n, 33);
    let key = SecpPublicKey::from_sec1(&pk).unwrap();
    let a = Address::from_public_key("cosmos", KeyType::Secp256k1, &key).unwrap();
    assert_eq!(
        a.to_string(),
        "cosmos1h806c7khnvmjlywdrkdgk2vrayy2mmvf9rxk2r"
    );

    // proto-signing/src/directsecp256k1wallet.spec.ts: fromKey/getAccounts.
    let sk: [u8; 32] = hex("b8c462d2bb0c1a92edf44f735021f16c270f28ee2c3d1cb49943a5e70a3c763e")
        .try_into()
        .unwrap();
    let sk = SecpPrivateKey::from_bytes(&sk).unwrap();
    assert_eq!(
        sk.public_key().serialize_compressed().to_vec(),
        hex("03f146c27639179e5b67b8646108f48e1a78b146c74939e34afaa5414ad5c93f8a")
    );
    let a = Address::from_public_key("cosmos", KeyType::Secp256k1, &sk.public_key()).unwrap();
    assert_eq!(
        a.to_string(),
        "cosmos1kxt5x5q2l57ma2d434pqpafxdm0mgeg9c8cvtx"
    );

    // proto-signing/src/testutils.ts: the faucet.
    let n = crate::base64::decode_to_slice("A08EGB7ro1ORuFhjOnZcSgwYlpe0DSFjVNUIkNNQxwKQ", &mut pk)
        .unwrap();
    assert_eq!(n, 33);
    let key = SecpPublicKey::from_sec1(&pk).unwrap();
    let a = Address::from_public_key("cosmos", KeyType::Secp256k1, &key).unwrap();
    assert_eq!(
        a.to_string(),
        "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs6"
    );
}

#[test]
fn address_codec() {
    let a: Address = "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs6"
        .parse()
        .unwrap();
    assert_eq!(a.hrp(), "cosmos");
    assert_eq!(a.bytes().len(), 20);
    // Upper case is the same address; mixed case is not an address.
    let up: Address = "COSMOS1PKPTRE7FDKL6GFRZLESJJVHXHLC3R4GMMK8RS6"
        .parse()
        .unwrap();
    assert_eq!(up, a);
    assert!(
        "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rS6"
            .parse::<Address>()
            .is_err()
    );
    // A wrong checksum.
    assert!(
        "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs7"
            .parse::<Address>()
            .is_err()
    );
    // Bech32m is not used by the Cosmos SDK.
    let mut buf = [0u8; ADDRESS_MAX_LEN];
    let n =
        bech32::encode_to_slice("cosmos", a.bytes(), bech32::Variant::Bech32m, &mut buf).unwrap();
    assert_eq!(
        Address::decode(core::str::from_utf8(&buf[..n]).unwrap()),
        Err(Error::InvalidAddress)
    );
    assert_eq!(
        Address::decode_with_hrp("cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs6", "osmo"),
        Err(Error::NetworkMismatch)
    );
    assert_eq!(
        Address::decode_with_hrp("cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs6", "cosmos"),
        Ok(a)
    );
    // The longest data and prefix fit the buffer.
    let big = Address::new(&"x".repeat(MAX_HRP_LEN), &[0xff; MAX_ADDRESS_BYTES]).unwrap();
    let n = big.encode_to_slice(&mut buf).unwrap();
    assert_eq!(n, ADDRESS_MAX_LEN);
    assert_eq!(
        Address::decode(core::str::from_utf8(&buf[..n]).unwrap()),
        Ok(big)
    );
    assert!(Address::new("cosmos", &[]).is_err());
    assert!(Address::new("", &[1]).is_err());
    assert!(Address::new("cos mos", &[1]).is_err());
    assert!(Address::new("cosmos", &[0; MAX_ADDRESS_BYTES + 1]).is_err());
}

#[test]
fn valoper() {
    // Cosmos Hub LCD: GET /cosmos/distribution/v1beta1/validators/
    // cosmosvaloper1n229vhepft6wnkt5tjpwmxdmcnfz55jv3vp77d gives its
    // operator account.
    let v: Address = "cosmosvaloper1n229vhepft6wnkt5tjpwmxdmcnfz55jv3vp77d"
        .parse()
        .unwrap();
    assert!(v.is_valoper());
    let acct = v.to_account().unwrap();
    assert_eq!(
        acct.to_string(),
        "cosmos1n229vhepft6wnkt5tjpwmxdmcnfz55jv5c4tj7"
    );
    assert!(!acct.is_valoper());
    assert_eq!(acct.to_valoper().unwrap(), v);
    assert_eq!(v.to_valoper(), Err(Error::InvalidAddress));
    assert_eq!(acct.to_account(), Err(Error::InvalidAddress));
    // A bare `valoper` prefix is not a validator prefix of anything.
    assert!(!Address::new("valoper", &[1; 20]).unwrap().is_valoper());
}

#[test]
fn key_types() {
    for t in [
        KeyType::Secp256k1,
        KeyType::EthermintSecp256k1,
        KeyType::InjectiveSecp256k1,
    ] {
        assert_eq!(KeyType::from_type_url(t.type_url()), Some(t));
    }
    assert_eq!(
        KeyType::from_type_url("/cosmos.crypto.ed25519.PubKey"),
        None
    );
}

#[test]
fn sign_and_verify_heap_free() {
    let key = SecpPrivateKey::from_bytes(&[3u8; 32]).unwrap();
    let d = sign_doc_digest(KeyType::Secp256k1, b"body", b"auth", "chain-1", 7);
    let sig = sign_digest(&key, &d);
    let bytes = sig.to_bytes();
    assert!(verify_digest(
        KeyType::Secp256k1,
        &key.public_key(),
        &d,
        &bytes
    ));
    // 65 bytes only for the Ethermint key types.
    assert!(!verify_digest(
        KeyType::Secp256k1,
        &key.public_key(),
        &d,
        &sig.to_bytes65()
    ));
    let d = sign_doc_digest(KeyType::EthermintSecp256k1, b"body", b"auth", "chain-1", 7);
    let sig = sign_digest(&key, &d);
    assert!(verify_digest(
        KeyType::EthermintSecp256k1,
        &key.public_key(),
        &d,
        &sig.to_bytes65()
    ));
    assert!(verify_digest(
        KeyType::EthermintSecp256k1,
        &key.public_key(),
        &d,
        &sig.to_bytes()
    ));
    // A high-S signature is refused.
    let mut high = sig.to_bytes();
    let n = hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let v = i16::from(n[i]) - i16::from(high[32 + i]) - borrow;
        high[32 + i] = v.rem_euclid(256) as u8;
        borrow = i16::from(v < 0);
    }
    assert!(!verify_digest(
        KeyType::EthermintSecp256k1,
        &key.public_key(),
        &d,
        &high
    ));
    // The hash of a TxRaw.
    assert_eq!(&tx_hash_hex(b"")[..8], b"E3B0C442");
}

// --- transactions ---

#[cfg(feature = "alloc")]
mod txs {
    use super::*;
    use crate::cosmos::tx::*;

    struct Vector {
        hash: &'static str,
        chain_id: &'static str,
        account_number: u64,
        signer: &'static str,
        tx: &'static str,
    }

    const VECTORS: &[Vector] = &[
        // Cosmos Hub 6A2C2E85, height 34298573: MsgSend (direct)
        Vector {
            hash: "6A2C2E85F070CD94CAFF99E7C9DFBA5A82EA33BC2B62FCC03B7F98BC908DA89C",
            chain_id: "cosmoshub-4",
            account_number: 3720959,
            signer: "cosmos1zq2ckklkt4enly03dsjznk932t0vljzrwvxrjt",
            tx: "CpUBCpIBChwvY29zbW9zLmJhbmsudjFiZXRhMS5Nc2dTZW5kEnIKLWNvc21vczF6cTJja2tsa3Q0ZW5seTAzZHNqem5rOTMydDB2bGp6cnd2eHJqdBItY29zbW9zMTI1bWU2OHk4Zng4OHd5cXdhNG1wNHEyY21nbHJuZXRzYTJrcjY4GhIKBXVhdG9tEgkyMzQxMzEwOTcSaApRCkYKHy9jb3Ntb3MuY3J5cHRvLnNlY3AyNTZrMS5QdWJLZXkSIwohA6lUwrAfaiFYLATBspFKPZxpUCCd2yzyrp82eNAbxAPjEgQKAggBGL8IEhMKDQoFdWF0b20SBDM0NTcQg7gIGkBvIuhOmlS6AifQCoUOg1xWywlMeZyAWFOi3/0ZDE5IrU/nubCxqH+4p1eePiRbraytpP7qlFv2TkcWgsrAGZeb",
        },
        // Cosmos Hub 43570DDE, height 34298569: MsgSend,MsgSend (direct)
        Vector {
            hash: "43570DDEE7B8512EA079D7AC479A288A289AC25B563661F986702BE032081A32",
            chain_id: "cosmoshub-4",
            account_number: 3195602,
            signer: "cosmos1c4y5ntwgxhf34qa692fz6gg5ltssqm3w85jrhr",
            tx: "Cs0CCo8BChwvY29zbW9zLmJhbmsudjFiZXRhMS5Nc2dTZW5kEm8KLWNvc21vczFjNHk1bnR3Z3hoZjM0cWE2OTJmejZnZzVsdHNzcW0zdzg1anJochItY29zbW9zMWxtamtreGplMHg1cGxsaGpzcGNnNndoazQ3cjBsbDhrZmc2dGFyGg8KBXVhdG9tEgYyNTAwMDAKjwEKHC9jb3Ntb3MuYmFuay52MWJldGExLk1zZ1NlbmQSbwotY29zbW9zMWM0eTVudHdneGhmMzRxYTY5MmZ6NmdnNWx0c3NxbTN3ODVqcmhyEi1jb3Ntb3MxbG1qa2t4amUweDVwbGxoanNwY2c2d2hrNDdyMGxsOGtmZzZ0YXIaDwoFdWF0b20SBjI1MDAwMBInc2VudCB3aXRoIEBpYmNfY29zbW9ib3QgKGFuZCB3aXRoIGxvdmUpEmgKUQpGCh8vY29zbW9zLmNyeXB0by5zZWNwMjU2azEuUHViS2V5EiMKIQJOv9JIJGKPhgcJletGAoqr5Hub5V2RdPFVfMtG2aEqGxIECgIIARiQCBITCg0KBXVhdG9tEgQ1MDAwEN20ChpAnprjykhbxso8oarhzwgdt7l4e7OBUW34uJcMJs5O6mZ4/7WZsPGDOoSkQ5LQ+M4A1tytiu151pS2gR34KLDLUg==",
        },
        // Cosmos Hub 4E2FD9A9, height 34298571: MsgSend (amino)
        Vector {
            hash: "4E2FD9A97AC54CD191373FED10E33555E3B297A2F5E3D9D630ECFB35AFA0BCFE",
            chain_id: "cosmoshub-4",
            account_number: 2689780,
            signer: "cosmos18sqdnywz9flynlh4mmv3nduzvf93jq40nthcd0",
            tx: "CpMBCpABChwvY29zbW9zLmJhbmsudjFiZXRhMS5Nc2dTZW5kEnAKLWNvc21vczE4c3Fkbnl3ejlmbHlubGg0bW12M25kdXp2ZjkzanE0MG50aGNkMBItY29zbW9zMXkzYWpkcHI2am12Mjc2aHB3enQzY2Zyd3JjN2x2ZDM0azBtMHA0GhAKBXVhdG9tEgc1MjAwMDAwEmYKUApGCh8vY29zbW9zLmNyeXB0by5zZWNwMjU2azEuUHViS2V5EiMKIQNePUI1tBGlJ5Rxe9xpQqWb3iAe5fGL4Tr2u5jlTX8BoxIECgIIfxgkEhIKDAoFdWF0b20SAzgwNxDHmQgaQMpf4mZfku6xNWBUQtzAPedkDxqTh6aE+cfk6RXSUAAbbu20MbeezmY7rY2JjP4akzNDPZsfPkmrZ+2Sd/OL1L8=",
        },
        // Cosmos Hub 53D1A8A0, height 34298577: MsgWithdrawDelegatorReward,MsgWithdrawDelegatorReward,MsgWithdrawDelegatorReward,MsgDelegate (direct)
        Vector {
            hash: "53D1A8A071FD3D642B51D3BAA1678C25F31F6AFA187BE8E0FD4461ADA215BEDB",
            chain_id: "cosmoshub-4",
            account_number: 1747024,
            signer: "cosmos1nvvtk25ev26zh2cajvaxrvhcp0zrjjssm6wht8",
            tx: "CqIFCqABCjcvY29zbW9zLmRpc3RyaWJ1dGlvbi52MWJldGExLk1zZ1dpdGhkcmF3RGVsZWdhdG9yUmV3YXJkEmUKLWNvc21vczFudnZ0azI1ZXYyNnpoMmNhanZheHJ2aGNwMHpyampzc202d2h0OBI0Y29zbW9zdmFsb3BlcjFuMjI5dmhlcGZ0Nndua3Q1dGpwd214ZG1jbmZ6NTVqdjN2cDc3ZAqgAQo3L2Nvc21vcy5kaXN0cmlidXRpb24udjFiZXRhMS5Nc2dXaXRoZHJhd0RlbGVnYXRvclJld2FyZBJlCi1jb3Ntb3MxbnZ2dGsyNWV2MjZ6aDJjYWp2YXhydmhjcDB6cmpqc3NtNndodDgSNGNvc21vc3ZhbG9wZXIxNTZncWY5ODM3dTdkNGM0Njc4eXQzcmw0bHM5YzV2dXVyc3JyemYKoAEKNy9jb3Ntb3MuZGlzdHJpYnV0aW9uLnYxYmV0YTEuTXNnV2l0aGRyYXdEZWxlZ2F0b3JSZXdhcmQSZQotY29zbW9zMW52dnRrMjVldjI2emgyY2FqdmF4cnZoY3AwenJqanNzbTZ3aHQ4EjRjb3Ntb3N2YWxvcGVyMWs2ZTdsMGx6NDk3bDhuanFqeHBkM2c0d2xrZGZ3ZTkzdXFmMDNrCp4BCiMvY29zbW9zLnN0YWtpbmcudjFiZXRhMS5Nc2dEZWxlZ2F0ZRJ3Ci1jb3Ntb3MxbnZ2dGsyNWV2MjZ6aDJjYWp2YXhydmhjcDB6cmpqc3NtNndodDgSNGNvc21vc3ZhbG9wZXIxbjIyOXZoZXBmdDZ3bmt0NXRqcHdteGRtY25mejU1anYzdnA3N2QaEAoFdWF0b20SBzMwNzYzNjUSFlN0YWtlIHZpYSBUcnVzdCBXYWxsZXQSaQpQCkYKHy9jb3Ntb3MuY3J5cHRvLnNlY3AyNTZrMS5QdWJLZXkSIwohAzl+W3x/MwQQ+5O8+ETL6RQckJLBqB/stacIOCFVmiJREgQKAggBGCUSFQoOCgV1YXRvbRIFNDM0MjYQ/MKEARpAEe1wHpztN3TX8UvUmyijlv7hJ/X0dFDKUOCPRmt5FxY6dq73K+YGSJ6+i5s8KKN01xVToEebDkWhq+ds45y/rw==",
        },
        // Cosmos Hub D8C7B1BE, height 34298235: MsgWithdrawDelegatorReward,MsgUndelegate,MsgWithdrawDelegatorReward (direct)
        Vector {
            hash: "D8C7B1BE4FFD664C7F51A0166680AEF9803AB04273BF4005708E0AF7D152F72D",
            chain_id: "cosmoshub-4",
            account_number: 1501228,
            signer: "cosmos1vnrjx0fhl9sys4n4rk0ns52dm4udy66mcc5xw3",
            tx: "CuoDCqABCjcvY29zbW9zLmRpc3RyaWJ1dGlvbi52MWJldGExLk1zZ1dpdGhkcmF3RGVsZWdhdG9yUmV3YXJkEmUKLWNvc21vczF2bnJqeDBmaGw5c3lzNG40cmswbnM1MmRtNHVkeTY2bWNjNXh3MxI0Y29zbW9zdmFsb3BlcjFncHg1MnI5aDN6ZXVsNDVhbXZjeTJweXNndmN3ZGR4cmd4NmNudgqhAQolL2Nvc21vcy5zdGFraW5nLnYxYmV0YTEuTXNnVW5kZWxlZ2F0ZRJ4Ci1jb3Ntb3Mxdm5yangwZmhsOXN5czRuNHJrMG5zNTJkbTR1ZHk2Nm1jYzV4dzMSNGNvc21vc3ZhbG9wZXIxZ3B4NTJyOWgzemV1bDQ1YW12Y3kycHlzZ3Zjd2RkeHJneDZjbnYaEQoFdWF0b20SCDU4NDA5MTY2CqABCjcvY29zbW9zLmRpc3RyaWJ1dGlvbi52MWJldGExLk1zZ1dpdGhkcmF3RGVsZWdhdG9yUmV3YXJkEmUKLWNvc21vczF2bnJqeDBmaGw5c3lzNG40cmswbnM1MmRtNHVkeTY2bWNjNXh3MxI0Y29zbW9zdmFsb3BlcjFoamFkaGo5bnF6cHllMnZrbWt6NHRoYWhoZDB6OGRoM3VkaHE3NBJqClAKRgofL2Nvc21vcy5jcnlwdG8uc2VjcDI1NmsxLlB1YktleRIjCiECDgSgINORwqoGbp9kjyMlXaSQ/hlrqkRgD+WiEJKfak8SBAoCCAEYCBIWCg8KBXVhdG9tEgY2MDAwMDAQoMuYARpATHQcaEM86Ge5gqq/P5YoM+oHnaXNBgD/zAhHnDn7Y/9976S1xDjzYmaG4Wfoqv54jiPC3wIc5fxWmQxw49ufAA==",
        },
        // Cosmos Hub 56456C8F, height 34298577: MsgWithdrawDelegatorReward,MsgDelegate (amino)
        Vector {
            hash: "56456C8FC42F8CD09BA51FFB7F4B96BCBAD6FA42E33FBDAD6002712D5B145534",
            chain_id: "cosmoshub-4",
            account_number: 1418616,
            signer: "cosmos1uhz57f2eaa3djlddy5dtlc8cncldfzaf8twr66",
            tx: "CtECCqABCjcvY29zbW9zLmRpc3RyaWJ1dGlvbi52MWJldGExLk1zZ1dpdGhkcmF3RGVsZWdhdG9yUmV3YXJkEmUKLWNvc21vczF1aHo1N2YyZWFhM2RqbGRkeTVkdGxjOGNuY2xkZnphZjh0d3I2NhI0Y29zbW9zdmFsb3BlcjE1Z3l6Y3Aya2FzMnludHY5azNwMHptNGs4eTZlODllY21rZXFlZQqeAQojL2Nvc21vcy5zdGFraW5nLnYxYmV0YTEuTXNnRGVsZWdhdGUSdwotY29zbW9zMXVoejU3ZjJlYWEzZGpsZGR5NWR0bGM4Y25jbGRmemFmOHR3cjY2EjRjb3Ntb3N2YWxvcGVyMTVneXpjcDJrYXMyeW50djlrM3Awem00azh5NmU4OWVjbWtlcWVlGhAKBXVhdG9tEgcxODM0MDY1EgtMZWRnZXIgTGl2ZRJpClEKRgofL2Nvc21vcy5jcnlwdG8uc2VjcDI1NmsxLlB1YktleRIjCiEC5VARswgiAHeMK2jPW68iBCiN+USMC3+dQ1druT7pY/8SBAoCCH8YrgESFAoOCgV1YXRvbRIFMjE4MzYQxKc1GkDicEd1u/tnEf6VtYon73fzn/71G7xapVcX/OO9BW/PCTcHfC5Gj6y3d64qZ4S22EweR5JXKugyWeU7Lhvbw7oM",
        },
        // Cosmos Hub 5F0FBF31, height 34298502: MsgUndelegate (amino)
        Vector {
            hash: "5F0FBF315A9CB3CAE240B5DA3C06F70459C09670CF5D9C09F624C043EEA4D7A4",
            chain_id: "cosmoshub-4",
            account_number: 2684894,
            signer: "cosmos12e5f5hggp0nvhry99hssjlhya9cmuug2ewn96u",
            tx: "CqUBCqIBCiUvY29zbW9zLnN0YWtpbmcudjFiZXRhMS5Nc2dVbmRlbGVnYXRlEnkKLWNvc21vczEyZTVmNWhnZ3AwbnZocnk5OWhzc2psaHlhOWNtdXVnMmV3bjk2dRI0Y29zbW9zdmFsb3BlcjE1N3Y3dGN6czQwYXhmZ2VqcDJtNDNrd3V6cWUwd3N5MHJ2OHB1dhoSCgV1YXRvbRIJMTU3NDA1ODM2EmcKUApGCh8vY29zbW9zLmNyeXB0by5zZWNwMjU2azEuUHViS2V5EiMKIQI+Np0ELcjZiYz5ALoMsCguWd8YbJR51pIaMdW9heQHQhIECgIIfxgTEhMKDQoFdWF0b20SBDU0MzQQtaU8GkBcJfH48vJC74j2KyHvRRdELEw5EDjJ8UOAKxcGlV1h2nmAhncb5FoDbOOx8ZovHoMj9ZkvlTaEEnxJHycf9JcQ",
        },
        // Noble 643281E5, height 66120792: MsgTransfer (direct)
        Vector {
            hash: "643281E5F29AC54AB88CAF5AF8AB1E6B0231A9983364479E4DBE5EEFA3707BC2",
            chain_id: "noble-1",
            account_number: 434877,
            signer: "noble13fp67nvwn7xte03qdklessemfpazftcelxjx3e",
            tx: "CsEBCr4BCikvaWJjLmFwcGxpY2F0aW9ucy50cmFuc2Zlci52MS5Nc2dUcmFuc2ZlchKQAQoIdHJhbnNmZXISC2NoYW5uZWwtMTc1GhEKBXV1c2RjEgg1OTgyOTcyOSIsbm9ibGUxM2ZwNjdudnduN3h0ZTAzcWRrbGVzc2VtZnBhemZ0Y2VseGp4M2UqKnppZzEzZnA2N252d243eHRlMDNxZGtsZXNzZW1mcGF6ZnRjZWswenV0bDIAONSjkvGZqLj4GBJoClAKRgofL2Nvc21vcy5jcnlwdG8uc2VjcDI1NmsxLlB1YktleRIjCiECCb0CIY7wy5fnKWHnLSPy662yi1JqvLbSTmbFU0LPEVYSBAoCCAEYCRIUCg4KBXV1c2RjEgUyMDAwMBDAmgwaQJQ9Mvbp04HBu7XE/ptiPBAcQR2TVhl+lZ1t9wuEwoWjYabvGexDesBiQgZAVBtCPF9fju5xk0d/ZoEibRK82z8=",
        },
        // Noble 42827C5E, height 66116861: MsgTransfer (amino)
        Vector {
            hash: "42827C5E2C4B95205EF1B217008C2702A09ECC00F95E7E489752325348D70BBC",
            chain_id: "noble-1",
            account_number: 420526,
            signer: "noble1y9rexynndwmycuut30zenkd9fu6mw0enzprqy4",
            tx: "Cs4PCssPCikvaWJjLmFwcGxpY2F0aW9ucy50cmFuc2Zlci52MS5Nc2dUcmFuc2ZlchKdDwoIdHJhbnNmZXISCWNoYW5uZWwtMRoQCgV1dXNkYxIHMjc3OTU5NiIsbm9ibGUxeTlyZXh5bm5kd215Y3V1dDMwemVua2Q5ZnU2bXcwZW56cHJxeTQqP29zbW8xMGEzazRodmszN2NjNGhueGN0dzRwOTVmaHNjZDJ6Nmgycm14MGF1a2M2cm04dTlxcXg5c21mc2g3dTIHCAEQ8MWKJUL7DXsid2FzbSI6eyJjb250cmFjdCI6Im9zbW8xMGEzazRodmszN2NjNGhueGN0dzRwOTVmaHNjZDJ6Nmgycm14MGF1a2M2cm04dTlxcXg5c21mc2g3dSIsIm1zZyI6eyJzd2FwX2FuZF9hY3Rpb24iOnsidXNlcl9zd2FwIjp7InNtYXJ0X3N3YXBfZXhhY3RfYXNzZXRfaW4iOnsic3dhcF92ZW51ZV9uYW1lIjoib3Ntb3Npcy1wb29sbWFuYWdlciIsInJvdXRlcyI6W3sib2ZmZXJfYXNzZXQiOnsibmF0aXZlIjp7ImRlbm9tIjoiaWJjLzQ5OEEwNzUxQzc5OEEwRDlBMzg5QUEzNjkxMTIzREFEQTU3REFBNEZFMTY1RDVDNzU4OTQ1MDVCODc2QkE2RTQiLCJhbW91bnQiOiI4MzM4NzgifX0sIm9wZXJhdGlvbnMiOlt7InBvb2wiOiIxNDY0IiwiZGVub21faW4iOiJpYmMvNDk4QTA3NTFDNzk4QTBEOUEzODlBQTM2OTExMjNEQURBNTdEQUE0RkUxNjVENUM3NTg5NDUwNUI4NzZCQTZFNCIsImRlbm9tX291dCI6InVvc21vIn0seyJwb29sIjoiMTQwMCIsImRlbm9tX2luIjoidW9zbW8iLCJkZW5vbV9vdXQiOiJpYmMvMjczOTRGQjA5MkQyRUNDRDU2MTIzQzc0RjM2RTRDMUY5MjYwMDFDRUFEQTlDQTk3RUE2MjJCMjVGNDFFNUVCMiJ9XX0seyJvZmZlcl9hc3NldCI6eyJuYXRpdmUiOnsiZGVub20iOiJpYmMvNDk4QTA3NTFDNzk4QTBEOUEzODlBQTM2OTExMjNEQURBNTdEQUE0RkUxNjVENUM3NTg5NDUwNUI4NzZCQTZFNCIsImFtb3VudCI6IjEzODk3OTgifX0sIm9wZXJhdGlvbnMiOlt7InBvb2wiOiIxMjUxIiwiZGVub21faW4iOiJpYmMvNDk4QTA3NTFDNzk4QTBEOUEzODlBQTM2OTExMjNEQURBNTdEQUE0RkUxNjVENUM3NTg5NDUwNUI4NzZCQTZFNCIsImRlbm9tX291dCI6ImliYy8yNzM5NEZCMDkyRDJFQ0NENTYxMjNDNzRGMzZFNEMxRjkyNjAwMUNFQURBOUNBOTdFQTYyMkIyNUY0MUU1RUIyIn1dfSx7Im9mZmVyX2Fzc2V0Ijp7Im5hdGl2ZSI6eyJkZW5vbSI6ImliYy80OThBMDc1MUM3OThBMEQ5QTM4OUFBMzY5MTEyM0RBREE1N0RBQTRGRTE2NUQ1Qzc1ODk0NTA1Qjg3NkJBNkU0IiwiYW1vdW50IjoiNTU1OTE5In19LCJvcGVyYXRpb25zIjpbeyJwb29sIjoiMjQ3NyIsImRlbm9tX2luIjoiaWJjLzQ5OEEwNzUxQzc5OEEwRDlBMzg5QUEzNjkxMTIzREFEQTU3REFBNEZFMTY1RDVDNzU4OTQ1MDVCODc2QkE2RTQiLCJkZW5vbV9vdXQiOiJpYmMvMjczOTRGQjA5MkQyRUNDRDU2MTIzQzc0RjM2RTRDMUY5MjYwMDFDRUFEQTlDQTk3RUE2MjJCMjVGNDFFNUVCMiJ9XX1dfX0sIm1pbl9hc3NldCI6eyJuYXRpdmUiOnsiZGVub20iOiJpYmMvMjczOTRGQjA5MkQyRUNDRDU2MTIzQzc0RjM2RTRDMUY5MjYwMDFDRUFEQTlDQTk3RUE2MjJCMjVGNDFFNUVCMiIsImFtb3VudCI6IjI3MjUyNTAifX0sInRpbWVvdXRfdGltZXN0YW1wIjoxNzk3MTc5NTIzNTA3MzUyODU4LCJwb3N0X3N3YXBfYWN0aW9uIjp7ImliY190cmFuc2ZlciI6eyJpYmNfaW5mbyI6eyJzb3VyY2VfY2hhbm5lbCI6ImNoYW5uZWwtMCIsInJlY2VpdmVyIjoiY29zbW9zMXk5cmV4eW5uZHdteWN1dXQzMHplbmtkOWZ1Nm13MGVuMnprZ3VtIiwibWVtbyI6IiIsInJlY292ZXJfYWRkcmVzcyI6Im9zbW8xeTlyZXh5bm5kd215Y3V1dDMwemVua2Q5ZnU2bXcwZW56ZTljMmYifX19LCJhZmZpbGlhdGVzIjpbeyJiYXNpc19wb2ludHNfZmVlIjoiNTciLCJhZGRyZXNzIjoib3NtbzFteTR0azQyMGdqbWhnZ3F3dnZoYTZleTkzOTBncXdmcmVlMnA0dSJ9LHsiYmFzaXNfcG9pbnRzX2ZlZSI6IjE4IiwiYWRkcmVzcyI6Im9zbW8xMmhscnc1amhndWV3c3U5bW14aGYwcmNlNzRmbnR3Y2RodnNhcnEifV19fX19EmgKUApGCh8vY29zbW9zLmNyeXB0by5zZWNwMjU2azEuUHViS2V5EiMKIQMYmutowu+vuFB94TLKrLqrEmV8iAeL0DMNksZqANsPJRIECgIIfxgBEhQKDgoFdXVzZGMSBTE2MjM3ELz0CRpAaDUsYO048onJzAWgCkDCNrQoEJFxtttuS3/awP3G8xEczcbAh7xsAoqFEiyyQWPKub13qy1TmzAiCYFoES4TSg==",
        },
        // Osmosis 0A658F42, height 77771812: MsgTransfer (direct)
        Vector {
            hash: "0A658F428865141CF0BB6A65B85849C2627FD2A353E29F307E8CD4C8396409A4",
            chain_id: "osmosis-1",
            account_number: 156411,
            signer: "osmo1qctsnew9jprsk2jdngu6ddemgd3h4f49sg49p8",
            tx: "CocCCv8BCikvaWJjLmFwcGxpY2F0aW9ucy50cmFuc2Zlci52MS5Nc2dUcmFuc2ZlchLRAQoIdHJhbnNmZXISC2NoYW5uZWwtMTA4GlQKRGliYy83QTA4QzZGMTFFRjBGNTlFQjg0MUI5Rjc4OEE4N0VDOUYyMzYxQzdEOTcwMzE1N0VDMTNEOTQwREM1MzAzMUZBEgw0MTQ5Mjc0MzgyMDkiK29zbW8xcWN0c25ldzlqcHJzazJqZG5ndTZkZGVtZ2QzaDRmNDlzZzQ5cDgqLGNoZXFkMXFjdHNuZXc5anByc2syamRuZ3U2ZGRlbWdkM2g0ZjQ5azMyNHV5MgcIARCfqpMNGL/oiiUSaApRCkYKHy9jb3Ntb3MuY3J5cHRvLnNlY3AyNTZrMS5QdWJLZXkSIwohAqjKo7oOoupzxcA+Yp4UmMplAZHgA+ZJjQDa8h4n9lwDEgQKAggBGIhPEhMKDQoFdW9zbW8SBDgyODUQjtIMGkANWHYcwf13J+l8gBlwXDGhZFBPgpOIFaFKyTz+FVmNi1DNpcDptvRUS7Y6YGUXiE27o8Mk43V9rpV7/uTx9qIt",
        },
        // Osmosis 23A25B65, height 77772966: MsgTransfer (amino)
        Vector {
            hash: "23A25B65E7B257B1700CAEF13D5707A70A71C4E6C81B59A90AFAD0F4D3259456",
            chain_id: "osmosis-1",
            account_number: 590731,
            signer: "osmo1f3fyna7x47jksagp0e6jp77wrtntss54vgdpll",
            tx: "CpICCv8BCikvaWJjLmFwcGxpY2F0aW9ucy50cmFuc2Zlci52MS5Nc2dUcmFuc2ZlchLRAQoIdHJhbnNmZXISDWNoYW5uZWwtNzkyNDEaUgpEaWJjL0U0M0FCQ0M3RTgwRTk5RTRFNkUxMjI2QUU1Njk1RERFMEY4M0NCNUMyNTdDRDA0RDQ3QzM2QjhCOTBDMUM4MzkSCjY1NTAwMDAwMDAiK29zbW8xZjNmeW5hN3g0N2prc2FncDBlNmpwNzd3cnRudHNzNTR2Z2RwbGwqLGZpcm1hMTNxaDQ5bnNubGd0Z2VhNTVhdG5wbjg2MHpobHUzZWRtMGZtMnA2MgcIARDCqNEMEglPc21vc2lzRkUY7vGKJRJpClEKRgofL2Nvc21vcy5jcnlwdG8uc2VjcDI1NmsxLlB1YktleRIjCiECA2nrDsajnxch0atx9hTX7uziUxQOuyC+V7LzqPAm+HcSBAoCCH8Y8ncSFAoOCgV1b3NtbxIFMTA2ODgQ6ZYNGkCQA9fFaBZYR/zRkT9dKEHQur6Ua66/rThaC8sHUi0MN3wPFM/9H3R6xpfZ3WfL7ZImdBDaGoc8R3mN+ZTBIKAa",
        },
        // Injective 82F30DC8, height 195730392: MsgSend (direct)
        Vector {
            hash: "82F30DC8334438CB06F82FF7C402B6FBAB025D469251937F98595EB03706AEFE",
            chain_id: "injective-1",
            account_number: 1092700,
            signer: "inj1megn94zcz2sam30zu5pdwqk6xehslzunmkrzdf",
            tx: "CpoBCpcBChwvY29zbW9zLmJhbmsudjFiZXRhMS5Nc2dTZW5kEncKKmluajFtZWduOTR6Y3oyc2FtMzB6dTVwZHdxazZ4ZWhzbHp1bm1rcnpkZhIqaW5qMXptOGhqcnZjN3YyNzdndGxkdGE3Y2VtNDI5dzVkcjJoc3d3N3AzGh0KA2luahIWNDkwNjM4OTM0MTU2MDAwMDAwMDAwMBKAAQpgClQKLS9pbmplY3RpdmUuY3J5cHRvLnYxYmV0YTEuZXRoc2VjcDI1NmsxLlB1YktleRIjCiECKbWQ61w/wbRZDeeViPLhW1gAu3fXRmTvcys54QyRcq8SBAoCCAEY6dECEhwKFgoDaW5qEg8xMDAwMDAwMDAwMDAwMDAQwJoMGkDKvOZEUVgnW1g4W2F9qv88YsNr0h7pP1/khkke/d0GQTcH7UyOmYp8ACpSMzEPHWPtI3f1fQh8RB43iZ4SY8fa",
        },
        // Injective BB849342, height 195729949: MsgSend (direct)
        Vector {
            hash: "BB84934226CB0E932039B17F7EFA600E2D49EEE50B6BB6C0D429FA17A867D353",
            chain_id: "injective-1",
            account_number: 2721197,
            signer: "inj1nggjewfkgcanzwgyg7zhguppkuaenme7k53827",
            tx: "CsQBCrgBChwvY29zbW9zLmJhbmsudjFiZXRhMS5Nc2dTZW5kEpcBCippbmoxbmdnamV3ZmtnY2FuendneWc3emhndXBwa3VhZW5tZTdrNTM4MjcSKmluajF1amV2dzloczQ3Z2Nwc21obGVzeDRjOHB1Y2dqbXhyM2pwdTN5Mxo9CjBlcmMyMDoweGEwMEM1OWZGNWEwODBEMmI5NTRkMGM3NWU0NkUyMmEwYzM3MTIzNWESCTEyNjI0MjM3NRiAgIT+pt7hERKpAQpeClQKLS9pbmplY3RpdmUuY3J5cHRvLnYxYmV0YTEuZXRoc2VjcDI1NmsxLlB1YktleRIjCiED5gHBncBMbIuubJLL+Yrm2ZelA6risJBtkm2XkMz3ftwSBAoCCAEYAhJHChUKA2luahIOODAwMDAwMDAwMDAwMDAQoMIeIippbmoxdWpldnc5aHM0N2djcHNtaGxlc3g0YzhwdWNnam14cjNqcHUzeTMaQEId7eM584d8IXRMTbXPixs9zNQKtmVPYP6Mr5VXS9/nBLYVu+QlH4IvfDjRnqKrASLLTy8DmTB5QpXeSSEFPBQ=",
        },
        // Injective 5A96CDC4, height 195729559: MsgTransfer (direct)
        Vector {
            hash: "5A96CDC417FF0B60F56DE5005F87F54BE0719EE8AF53F83FF5E59B2FD010F653",
            chain_id: "injective-1",
            account_number: 1344397,
            signer: "inj1jys9rrrhyl9wy43f7jqp42r7m3je7ukf70gx4u",
            tx: "CsMBCsABCikvaWJjLmFwcGxpY2F0aW9ucy50cmFuc2Zlci52MS5Nc2dUcmFuc2ZlchKSAQoIdHJhbnNmZXISCWNoYW5uZWwtOBoZCgNpbmoSEjI2MDAwMDAwMDAwMDAwMDAwMCIqaW5qMWp5czlycnJoeWw5d3k0M2Y3anFwNDJyN20zamU3dWtmNzBneDR1Kitvc21vMWdlbXNyNGRzcnh2bXB1MnBnejBkM3l6NWVtOTZlMHFsbmNqZ2RhMgcIARDf7YolEn8KXwpUCi0vaW5qZWN0aXZlLmNyeXB0by52MWJldGExLmV0aHNlY3AyNTZrMS5QdWJLZXkSIwohArWDmw9lSnvzWEKehZiLY1XpNFKuadYQXzhAhqU2uHfBEgQKAggBGM4BEhwKFgoDaW5qEg8xOTA0OTEwMDAwMDAwMDAQm9ALGkAtQyDBcBf9HpL8H2WuwXBbiptYcP0S5t5pqgYt7oetl0qyFFN5aLDFaFeWXpZEH4PoEg8BrnfpeRVQ479fu/G0",
        },
        // Injective 7647A749, height 195730398: MsgSend (amino)
        Vector {
            hash: "7647A749037615591F049B8B29465E9ED6944AF7B14F91220C1D9F9295F3F7DF",
            chain_id: "injective-1",
            account_number: 1641973,
            signer: "inj1slkasv6ejju4cl33ylntdac70luxaknly003lq",
            tx: "CpgBCpUBChwvY29zbW9zLmJhbmsudjFiZXRhMS5Nc2dTZW5kEnUKKmluajFzbGthc3Y2ZWpqdTRjbDMzeWxudGRhYzcwbHV4YWtubHkwMDNscRIqaW5qMTJhd3F3M3RyZXgzNzM3OGw5bnBnOXRwNjI4ZDJrNzJoeTRtcnZnGhsKA2luahIUNDAwMDAwMDAwMDAwMDAwMDAwMDASfgpeClQKLS9pbmplY3RpdmUuY3J5cHRvLnYxYmV0YTEuZXRoc2VjcDI1NmsxLlB1YktleRIjCiECnURqpTAhKIN94aLya1LWl0tXLOdP6MAmtSJUfVe+gg8SBAoCCH8YORIcChYKA2luahIPMTc5NTE1MDAwMDAwMDAwELv6ChpAMNlKlYR6AII0tCFHonOFPh7/YIms5Woh5Ja8w3WRdkpzAjXll3fAhdChRbNwykxiZ/ys7y0crzNkWTx3C9aJtA==",
        },
        // Dymension CFFA7B79, height 24955710: MsgSwapExactAmountIn (direct)
        Vector {
            hash: "CFFA7B79848CCB51D8970BB1BFFDEB046BB81A47158F4D0B13F81E65B1EDBA8E",
            chain_id: "dymension_1100-1",
            account_number: 510391,
            signer: "dym1fqyry4vfnmj5wm6c4cket2fm544n7y6xe66xfs",
            tx: "CuEBCt4BCjkvZHltZW5zaW9ueHl6LmR5bWVuc2lvbi5nYW1tLnYxYmV0YTEuTXNnU3dhcEV4YWN0QW1vdW50SW4SoAEKKmR5bTFmcXlyeTR2Zm5tajV3bTZjNGNrZXQyZm01NDRuN3k2eGU2NnhmcxJICEYSRGliYy8zNzEzRDFEOEY0QkE3NzlBNkI0NzA1Qjg2OTU2MzREQkE2OEQ4NEU0MDREMzk5ODZFOTgzOTE0MzUzRUY1Q0EyGh4KBGFkeW0SFjI5MTk1NDAwMzg4NzI2OTE5MzM5MTYiCDMwMDQzOTQ0En0KWwpPCigvZXRoZXJtaW50LmNyeXB0by52MS5ldGhzZWNwMjU2azEuUHViS2V5EiMKIQOBBLlmjw3comy3dMTH9NJXDFO6gLJ/LmuSwJRnOYOHWRIECgIIARj08gcSHgoYCgRhZHltEhA4MDAwMDAwMDAwMDAwMDAwEIC1GBpB0jwXu7z8p5NvEE72yMqYyqB6WXWqGHI7jZhQXp8oH9QRTXh+V7uS05gHA2Ww3t7R+cThaencs9kIj1wjQzoGDgE=",
        },
        // Dymension D5AEEBBA, height 24955746: MsgSend (amino)
        Vector {
            hash: "D5AEEBBA8173E51C6E2812C045B2ED0024373FE7CED3F92EEC8399B8C342FDCE",
            chain_id: "dymension_1100-1",
            account_number: 1002266,
            signer: "dym1w7syrnlrnwfkdt5a3s8l09u6uywnsdxw6hp46c",
            tx: "CpkBCpYBChwvY29zbW9zLmJhbmsudjFiZXRhMS5Nc2dTZW5kEnYKKmR5bTF3N3N5cm5scm53ZmtkdDVhM3M4bDA5dTZ1eXduc2R4dzZocDQ2YxIqZHltMXhtOGF6cDgycXQ5Y3l0emc1Z3VoeDhjanJqbXJ1bnY5eGVqMDY4GhwKBGFkeW0SFDIyMTI0MzA4ODc3MjI0Mjc2NzgyEnsKWQpPCigvZXRoZXJtaW50LmNyeXB0by52MS5ldGhzZWNwMjU2azEuUHViS2V5EiMKIQOcVt9BOgeZ/0GbSSh9ZaUeocNCUW/4WfUMARhOX6AUtxIECgIIfxgDEh4KGAoEYWR5bRIQMzYxNjUwMDAwMDAwMDAwMBDZhAsaQJB3OIPRk1GwX1XTkgvX50eRN8yytN1SBBtUYi5R4IyqRC9IpdPO6Gq8dSQM3kd9MPPAEK7LAHzfkaym87zW4fQ=",
        },
    ];

    fn raw(v: &Vector) -> std::vec::Vec<u8> {
        crate::base64::decode(v.tx).unwrap()
    }

    #[test]
    fn mainnet_round_trip_hash_and_signature() {
        for v in VECTORS {
            let raw = raw(v);
            assert_eq!(core::str::from_utf8(&tx_hash_hex(&raw)).unwrap(), v.hash);
            let tx = Tx::decode(&raw).unwrap_or_else(|e| panic!("{}: {e}", v.hash));
            assert_eq!(tx.encode(), raw, "{}", v.hash);
            assert_eq!(tx.hash_hex(), v.hash);
            assert_eq!(TxRaw::decode(&raw).unwrap().encode(), raw);
            tx.verify(0, v.chain_id, v.account_number)
                .unwrap_or_else(|e| panic!("{}: {e}", v.hash));
            // Another account number, or chain, does not verify.
            assert_eq!(
                tx.verify(0, v.chain_id, v.account_number + 1),
                Err(Error::SignatureVerification(0))
            );
            assert_eq!(
                tx.verify(0, "other-1", v.account_number),
                Err(Error::SignatureVerification(0))
            );
            // The signer's key gives the signer's account.
            let Some(PublicKey::Secp256k1(t, k)) = &tx.auth_info.signer_infos[0].public_key else {
                panic!("{}: no secp256k1 key", v.hash)
            };
            let signer: Address = v.signer.parse().unwrap();
            let key = SecpPublicKey::from_sec1(k).unwrap();
            assert_eq!(
                Address::from_public_key(signer.hrp(), *t, &key).unwrap(),
                signer,
                "{}",
                v.hash
            );
        }
    }

    fn find(prefix: &str) -> Tx {
        let v = VECTORS.iter().find(|v| v.hash.starts_with(prefix)).unwrap();
        Tx::decode(&raw(v)).unwrap()
    }

    #[test]
    fn mainnet_contents() {
        // Cosmos Hub MsgSend.
        let tx = find("6A2C2E85");
        assert_eq!(
            tx.body.messages,
            [Msg::Send(MsgSend::new(
                "cosmos1zq2ckklkt4enly03dsjznk932t0vljzrwvxrjt",
                "cosmos125me68y8fx88wyqwa4mp4q2cmglrnetsa2kr68",
                std::vec![Coin::new(234_131_097, "uatom")],
            ))]
        );
        assert_eq!(
            tx.auth_info.fee,
            Fee::new(std::vec![Coin::new(3457, "uatom")], 138_243)
        );
        assert_eq!(tx.auth_info.signer_infos[0].sequence, 1087);
        assert_eq!(
            tx.auth_info.signer_infos[0].mode_info,
            ModeInfo::Single(SIGN_MODE_DIRECT)
        );

        // Rewards and a delegation.
        let tx = find("53D1A8A0");
        assert_eq!(tx.body.memo, "Stake via Trust Wallet");
        assert_eq!(
            tx.body.messages[0],
            Msg::WithdrawDelegatorReward(MsgWithdrawDelegatorReward::new(
                "cosmos1nvvtk25ev26zh2cajvaxrvhcp0zrjjssm6wht8",
                "cosmosvaloper1n229vhepft6wnkt5tjpwmxdmcnfz55jv3vp77d"
            ))
        );
        assert!(matches!(&tx.body.messages[3], Msg::Delegate(d)
            if d.validator_address == "cosmosvaloper1n229vhepft6wnkt5tjpwmxdmcnfz55jv3vp77d"));

        // An undelegation, signed with amino JSON.
        let tx = find("5F0FBF31");
        assert_eq!(
            tx.body.messages,
            [Msg::Undelegate(MsgDelegate::new(
                "cosmos12e5f5hggp0nvhry99hssjlhya9cmuug2ewn96u",
                "cosmosvaloper157v7tczs40axfgejp2m43kwuzqe0wsy0rv8puv",
                Coin::new(157_405_836, "uatom"),
            ))]
        );
        assert_eq!(
            tx.auth_info.signer_infos[0].mode_info,
            ModeInfo::Single(SIGN_MODE_LEGACY_AMINO_JSON)
        );

        // USDC out of Noble with a timeout timestamp.
        let tx = find("643281E5");
        assert_eq!(
            tx.body.messages,
            [Msg::Transfer(
                MsgTransfer::new(
                    "channel-175",
                    Coin::new(59_829_729, "uusdc"),
                    "noble13fp67nvwn7xte03qdklessemfpazftcelxjx3e",
                    "zig13fp67nvwn7xte03qdklessemfpazftcek0zutl",
                )
                .with_timeout_timestamp(1_797_183_923_263_148_500)
            )]
        );

        // An Osmosis transfer with a timeout height, in a body with one.
        let tx = find("0A658F42");
        assert_eq!(tx.body.timeout_height, 77_771_839);
        let Msg::Transfer(t) = &tx.body.messages[0] else {
            panic!()
        };
        assert_eq!(
            t.timeout_height,
            Height {
                revision_number: 1,
                revision_height: 27_579_679
            }
        );
        assert_eq!(t.timeout_timestamp, 0);
        assert_eq!(t.receiver, "cheqd1qctsnew9jprsk2jdngu6ddemgd3h4f49k324uy");

        // Injective: a fee granter and a timeout height.
        let tx = find("BB849342");
        assert_eq!(
            tx.auth_info.fee.granter,
            "inj1ujevw9hs47gcpsmhlesx4c8pucgjmxr3jpu3y3"
        );
        assert_eq!(tx.body.timeout_height, 10_000_000_000_000_000);
        assert!(matches!(
            tx.auth_info.signer_infos[0].public_key,
            Some(PublicKey::Secp256k1(KeyType::InjectiveSecp256k1, _))
        ));

        // Dymension: a message this module does not model, a 65-byte
        // Ethermint signature.
        let tx = find("CFFA7B79");
        assert!(matches!(&tx.body.messages[0], Msg::Other(a)
            if a.type_url == "/dymensionxyz.dymension.gamm.v1beta1.MsgSwapExactAmountIn"));
        assert_eq!(tx.signatures[0].len(), 65);
        assert!(matches!(
            tx.auth_info.signer_infos[0].public_key,
            Some(PublicKey::Secp256k1(KeyType::EthermintSecp256k1, _))
        ));
    }

    #[test]
    fn mainnet_tampering_breaks_signature() {
        let mut tx = find("6A2C2E85");
        let Msg::Send(s) = &mut tx.body.messages[0] else {
            panic!()
        };
        s.amount[0].amount = "234131098".into();
        assert_eq!(
            tx.verify(0, "cosmoshub-4", 3_720_959),
            Err(Error::SignatureVerification(0))
        );
        let mut tx = find("42827C5E"); // amino JSON
        tx.body.memo = "x".into();
        assert_eq!(
            tx.verify(0, "noble-1", 420_526),
            Err(Error::SignatureVerification(0))
        );
    }

    struct CosmjsVector {
        account_number: u64,
        sequence: u64,
        body_bytes: &'static str,
        auth_info_bytes: &'static str,
        sign_bytes: &'static str,
        signature: &'static str,
        signed_tx_bytes: &'static str,
    }

    // proto-signing/src/testutils.ts `testVectors` (chain id
    // `simd-testing`, see signing.spec.ts).
    const COSMJS: &[CosmjsVector] = &[
        CosmjsVector {
            account_number: 1,
            sequence: 0,
            body_bytes: "0a90010a1c2f636f736d6f732e62616e6b2e763162657461312e4d736753656e6412700a2d636f736d6f7331706b707472653766646b6c366766727a6c65736a6a766878686c63337234676d6d6b38727336122d636f736d6f7331717970717870713971637273737a673270767871367273307a716733797963356c7a763778751a100a0575636f736d120731323334353637",
            auth_info_bytes: "0a4e0a460a1f2f636f736d6f732e63727970746f2e736563703235366b312e5075624b657912230a21034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c7029012040a02080112130a0d0a0575636f736d12043230303010c09a0c",
            sign_bytes: "0a93010a90010a1c2f636f736d6f732e62616e6b2e763162657461312e4d736753656e6412700a2d636f736d6f7331706b707472653766646b6c366766727a6c65736a6a766878686c63337234676d6d6b38727336122d636f736d6f7331717970717870713971637273737a673270767871367273307a716733797963356c7a763778751a100a0575636f736d12073132333435363712650a4e0a460a1f2f636f736d6f732e63727970746f2e736563703235366b312e5075624b657912230a21034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c7029012040a02080112130a0d0a0575636f736d12043230303010c09a0c1a0c73696d642d74657374696e672001",
            signature: "c9dd20e07464d3a688ff4b710b1fbc027e495e797cfa0b4804da2ed117959227772de059808f765aa29b8f92edf30f4c2c5a438e30d3fe6897daa7141e3ce6f9",
            signed_tx_bytes: "0a93010a90010a1c2f636f736d6f732e62616e6b2e763162657461312e4d736753656e6412700a2d636f736d6f7331706b707472653766646b6c366766727a6c65736a6a766878686c63337234676d6d6b38727336122d636f736d6f7331717970717870713971637273737a673270767871367273307a716733797963356c7a763778751a100a0575636f736d12073132333435363712650a4e0a460a1f2f636f736d6f732e63727970746f2e736563703235366b312e5075624b657912230a21034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c7029012040a02080112130a0d0a0575636f736d12043230303010c09a0c1a40c9dd20e07464d3a688ff4b710b1fbc027e495e797cfa0b4804da2ed117959227772de059808f765aa29b8f92edf30f4c2c5a438e30d3fe6897daa7141e3ce6f9",
        },
        CosmjsVector {
            account_number: 1,
            sequence: 1,
            body_bytes: "0a90010a1c2f636f736d6f732e62616e6b2e763162657461312e4d736753656e6412700a2d636f736d6f7331706b707472653766646b6c366766727a6c65736a6a766878686c63337234676d6d6b38727336122d636f736d6f7331717970717870713971637273737a673270767871367273307a716733797963356c7a763778751a100a0575636f736d120731323334353637",
            auth_info_bytes: "0a500a460a1f2f636f736d6f732e63727970746f2e736563703235366b312e5075624b657912230a21034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c7029012040a020801180112130a0d0a0575636f736d12043230303010c09a0c",
            sign_bytes: "0a93010a90010a1c2f636f736d6f732e62616e6b2e763162657461312e4d736753656e6412700a2d636f736d6f7331706b707472653766646b6c366766727a6c65736a6a766878686c63337234676d6d6b38727336122d636f736d6f7331717970717870713971637273737a673270767871367273307a716733797963356c7a763778751a100a0575636f736d12073132333435363712670a500a460a1f2f636f736d6f732e63727970746f2e736563703235366b312e5075624b657912230a21034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c7029012040a020801180112130a0d0a0575636f736d12043230303010c09a0c1a0c73696d642d74657374696e672001",
            signature: "525adc7e61565a509c60497b798c549fbf217bb5cd31b24cc9b419d098cc95330c99ecc4bc72448f85c365a4e3f91299a3d40412fb3751bab82f1940a83a0a4c",
            signed_tx_bytes: "0a93010a90010a1c2f636f736d6f732e62616e6b2e763162657461312e4d736753656e6412700a2d636f736d6f7331706b707472653766646b6c366766727a6c65736a6a766878686c63337234676d6d6b38727336122d636f736d6f7331717970717870713971637273737a673270767871367273307a716733797963356c7a763778751a100a0575636f736d12073132333435363712670a500a460a1f2f636f736d6f732e63727970746f2e736563703235366b312e5075624b657912230a21034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c7029012040a020801180112130a0d0a0575636f736d12043230303010c09a0c1a40525adc7e61565a509c60497b798c549fbf217bb5cd31b24cc9b419d098cc95330c99ecc4bc72448f85c365a4e3f91299a3d40412fb3751bab82f1940a83a0a4c",
        },
        CosmjsVector {
            account_number: 1,
            sequence: 2,
            body_bytes: "0a90010a1c2f636f736d6f732e62616e6b2e763162657461312e4d736753656e6412700a2d636f736d6f7331706b707472653766646b6c366766727a6c65736a6a766878686c63337234676d6d6b38727336122d636f736d6f7331717970717870713971637273737a673270767871367273307a716733797963356c7a763778751a100a0575636f736d120731323334353637",
            auth_info_bytes: "0a500a460a1f2f636f736d6f732e63727970746f2e736563703235366b312e5075624b657912230a21034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c7029012040a020801180212130a0d0a0575636f736d12043230303010c09a0c",
            sign_bytes: "0a93010a90010a1c2f636f736d6f732e62616e6b2e763162657461312e4d736753656e6412700a2d636f736d6f7331706b707472653766646b6c366766727a6c65736a6a766878686c63337234676d6d6b38727336122d636f736d6f7331717970717870713971637273737a673270767871367273307a716733797963356c7a763778751a100a0575636f736d12073132333435363712670a500a460a1f2f636f736d6f732e63727970746f2e736563703235366b312e5075624b657912230a21034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c7029012040a020801180212130a0d0a0575636f736d12043230303010c09a0c1a0c73696d642d74657374696e672001",
            signature: "f3f2ca73806f2abbf6e0fe85f9b8af66f0e9f7f79051fdb8abe5bb8633b17da132e82d577b9d5f7a6dae57a144efc9ccc6eef15167b44b3b22a57240109762af",
            signed_tx_bytes: "0a93010a90010a1c2f636f736d6f732e62616e6b2e763162657461312e4d736753656e6412700a2d636f736d6f7331706b707472653766646b6c366766727a6c65736a6a766878686c63337234676d6d6b38727336122d636f736d6f7331717970717870713971637273737a673270767871367273307a716733797963356c7a763778751a100a0575636f736d12073132333435363712670a500a460a1f2f636f736d6f732e63727970746f2e736563703235366b312e5075624b657912230a21034f04181eeba35391b858633a765c4a0c189697b40d216354d50890d350c7029012040a020801180212130a0d0a0575636f736d12043230303010c09a0c1a40f3f2ca73806f2abbf6e0fe85f9b8af66f0e9f7f79051fdb8abe5bb8633b17da132e82d577b9d5f7a6dae57a144efc9ccc6eef15167b44b3b22a57240109762af",
        },
    ];

    #[cfg(all(feature = "bip32", feature = "bip39"))]
    const FAUCET_MNEMONIC: &str = "economy stock theory fatal elder harbor betray wasp final emotion task crumble siren bottom lizard educate guess current outdoor pair theory focus wife stone";
    const FAUCET_PUBKEY: &str = "A08EGB7ro1ORuFhjOnZcSgwYlpe0DSFjVNUIkNNQxwKQ";

    #[test]
    fn cosmjs_sign_docs() {
        let pk = SecpPublicKey::from_sec1(&crate::base64::decode(FAUCET_PUBKEY).unwrap()).unwrap();
        for v in COSMJS {
            let body = TxBody::decode(&hex(v.body_bytes)).unwrap();
            let auth = AuthInfo::decode(&hex(v.auth_info_bytes)).unwrap();
            assert_eq!(body.encode(), hex(v.body_bytes));
            assert_eq!(auth.encode(), hex(v.auth_info_bytes));
            assert_eq!(auth.signer_infos[0].sequence, v.sequence);
            assert_eq!(
                auth.signer_infos[0],
                SignerInfo::new(KeyType::Secp256k1, &pk, v.sequence)
            );
            assert_eq!(
                body.messages,
                [Msg::Send(MsgSend::new(
                    "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs6",
                    "cosmos1qypqxpq9qcrsszg2pvxq6rs0zqg3yyc5lzv7xu",
                    std::vec![Coin::new(1_234_567, "ucosm")],
                ))]
            );
            assert_eq!(
                auth.fee,
                Fee::new(std::vec![Coin::new(2000, "ucosm")], 200_000)
            );
            let mut tx = Tx::new(body, auth);
            let doc = tx.sign_doc("simd-testing", v.account_number);
            assert_eq!(doc.encode(), hex(v.sign_bytes));
            assert_eq!(
                doc.digest(KeyType::Secp256k1),
                crate::hash::sha256_once(&hex(v.sign_bytes))
            );
            tx.signatures.push(hex(v.signature));
            assert_eq!(tx.encode(), hex(v.signed_tx_bytes));
            tx.verify(0, "simd-testing", v.account_number).unwrap();
            assert_eq!(Tx::decode(&hex(v.signed_tx_bytes)).unwrap(), tx);
        }
    }

    /// The faucet key, derived as cosmjs does (`m/44'/118'/0'/0/0`), signs
    /// the test vectors to the same (RFC 6979) signatures.
    #[cfg(all(feature = "bip32", feature = "bip39"))]
    #[test]
    fn cosmjs_signatures() {
        use crate::bip32::ExtendedPrivKey;
        let seed = crate::bip39::mnemonic_to_seed(FAUCET_MNEMONIC, "");
        let h = 0x8000_0000;
        let key = ExtendedPrivKey::from_seed(&*seed)
            .unwrap()
            .derive_path([44 | h, COIN_TYPE | h, h, 0, 0])
            .unwrap();
        let key = key.private_key();
        assert_eq!(
            Address::from_public_key("cosmos", KeyType::Secp256k1, &key.public_key())
                .unwrap()
                .to_string(),
            "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs6"
        );
        for v in COSMJS {
            let mut tx = Tx::new(
                TxBody::decode(&hex(v.body_bytes)).unwrap(),
                AuthInfo::decode(&hex(v.auth_info_bytes)).unwrap(),
            );
            tx.sign(key, "simd-testing", v.account_number).unwrap();
            assert_eq!(tx.signatures, [hex(v.signature)]);
            assert_eq!(tx.encode(), hex(v.signed_tx_bytes));
        }
    }

    #[test]
    fn build_sign_both_modes() {
        let key = SecpPrivateKey::from_bytes(&[9u8; 32]).unwrap();
        for (kt, hrp) in [
            (KeyType::Secp256k1, "noble"),
            (KeyType::EthermintSecp256k1, "dym"),
            (KeyType::InjectiveSecp256k1, "inj"),
        ] {
            let me = Address::from_public_key(hrp, kt, &key.public_key())
                .unwrap()
                .to_string();
            let msgs = std::vec![
                Msg::Transfer(
                    MsgTransfer::new("channel-1", Coin::new(5, "uusdc"), &me, "osmo1xyz")
                        .with_timeout_height(1, 100)
                        .with_memo("<&>\u{2028}\"\\\n\u{1}é"),
                ),
                Msg::Delegate(MsgDelegate::new(&me, "val", Coin::new(1, "u"))),
                Msg::Undelegate(MsgDelegate::new(&me, "val", Coin::new(1, "u"))),
                Msg::WithdrawDelegatorReward(MsgWithdrawDelegatorReward::new(&me, "val")),
                Msg::Send(MsgSend::new(&me, "x", std::vec![])),
            ];
            for mode in [SIGN_MODE_DIRECT, SIGN_MODE_LEGACY_AMINO_JSON] {
                let mut fee = Fee::new(std::vec![], 100);
                fee.payer = "p".into();
                let mut tx = Tx::new(
                    TxBody::new(msgs.clone()).with_timeout_height(9),
                    AuthInfo::new(
                        std::vec![SignerInfo::new(kt, &key.public_key(), 3).with_mode(mode)],
                        fee,
                    ),
                );
                assert_eq!(tx.verify(0, "c", 1), Err(Error::MissingSignatures));
                tx.sign(&key, "c", 1).unwrap();
                tx.verify(0, "c", 1).unwrap();
                assert_eq!(tx.signatures[0].len(), 64);
                let back = Tx::decode(&tx.encode()).unwrap();
                assert_eq!(back, tx);
                back.verify(0, "c", 1).unwrap();
            }
            // Unknown messages have no amino form.
            let mut tx = Tx::new(
                TxBody::new(std::vec![Msg::Other(Any::new("/x.Y", std::vec![1]))]),
                AuthInfo::new(
                    std::vec![
                        SignerInfo::new(kt, &key.public_key(), 0)
                            .with_mode(SIGN_MODE_LEGACY_AMINO_JSON)
                    ],
                    Fee::default(),
                ),
            );
            assert_eq!(tx.sign(&key, "c", 1), Err(Error::UnsupportedField));
            tx.auth_info.signer_infos[0].mode_info = ModeInfo::Single(SIGN_MODE_DIRECT);
            tx.sign(&key, "c", 1).unwrap();
            tx.verify(0, "c", 1).unwrap();
        }
        let other = SecpPrivateKey::from_bytes(&[8u8; 32]).unwrap();
        let mut tx = Tx::new(
            TxBody::default(),
            AuthInfo::new(
                std::vec![SignerInfo::new(KeyType::Secp256k1, &key.public_key(), 0)],
                Fee::default(),
            ),
        );
        assert_eq!(tx.sign(&other, "c", 1), Err(Error::NotRequiredSigner));
        assert_eq!(tx.verify(1, "c", 1), Err(Error::IndexOutOfRange));
    }

    #[test]
    fn amino_json_form() {
        // The shape of cosmjs' signdoc.spec.ts / aminomessages.spec.ts:
        // sorted keys, 64-bit integers as strings, empty values left out.
        let tx = Tx::new(
            TxBody::new(std::vec![Msg::Transfer(MsgTransfer::new(
                "testchannel",
                Coin::new(1234, "utest"),
                "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs6",
                "cosmos10dyr9899g6t0pelew4nvf4j5c3jcgv0r73qga5",
            ),)])
            .with_memo("a<b"),
            AuthInfo::new(
                std::vec![
                    SignerInfo::new(
                        KeyType::Secp256k1,
                        &SecpPrivateKey::from_bytes(&[1; 32]).unwrap().public_key(),
                        54
                    )
                    .with_mode(SIGN_MODE_LEGACY_AMINO_JSON)
                ],
                Fee::new(std::vec![Coin::new(2000, "ucosm")], 200_000),
            ),
        );
        let json =
            std::string::String::from_utf8(tx.sign_bytes(0, "testspace-12", 7).unwrap()).unwrap();
        assert_eq!(
            json,
            r#"{"account_number":"7","chain_id":"testspace-12","fee":{"amount":[{"amount":"2000","denom":"ucosm"}],"gas":"200000"},"memo":"a\u003cb","msgs":[{"type":"cosmos-sdk/MsgTransfer","value":{"receiver":"cosmos10dyr9899g6t0pelew4nvf4j5c3jcgv0r73qga5","sender":"cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs6","source_channel":"testchannel","source_port":"transfer","timeout_height":{},"token":{"amount":"1234","denom":"utest"}}}],"sequence":"54"}"#
        );
    }

    #[test]
    fn malformed() {
        assert!(Tx::decode(&[0x0a]).is_err());
        assert!(Tx::decode(&[0x0a, 5, 1]).is_err());
        // Unknown TxRaw field.
        assert_eq!(Tx::decode(&[0x20, 1]), Err(Error::UnsupportedField));
        // A body with an unknown field.
        assert_eq!(TxBody::decode(&[0x30, 1]), Err(Error::UnsupportedField));
        // A non-minimal varint.
        assert_eq!(
            TxBody::decode(&[0x18, 0x81, 0x00]),
            Err(Error::NonCanonical)
        );
        // Fields out of order.
        assert_eq!(
            TxBody::decode(&[0x18, 1, 0x12, 1, b'm']),
            Err(Error::NonCanonical)
        );
        // A typed message with an unknown field stays an Any.
        let any = Any::new(
            "/cosmos.bank.v1beta1.MsgSend",
            std::vec![0x0a, 1, b'a', 0x50, 1],
        );
        assert_eq!(Msg::from_any(any.clone()), Msg::Other(any));
        // Varint overflow.
        assert!(
            TxBody::decode(&[
                0x18, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02
            ])
            .is_err()
        );
    }
}

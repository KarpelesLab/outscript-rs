//! Certificates, withdrawals, mint, metadata and native scripts, against
//! mainnet transactions.
//!
//! The vectors in `testdata/cardano/` are mainnet transactions (epoch 673,
//! blocks 14320014 to 14320114) as Koios returned them
//! (`https://api.koios.rest/api/v1/tx_cbor`, `_tx_hashes`): their id is the
//! hash Koios lists them under, and their witnesses are the ones the chain
//! accepted.

use super::*;
use crate::cardano::{cardano_key_hash, cardano_reward_address, parse_cardano_address};
use crate::cbor::split_array_items;

fn h<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).unwrap();
    out
}

fn key(s: &str) -> CardanoCredential {
    CardanoCredential::KeyHash(h(s))
}

/// An indefinite envelope, body, tagged input set, input, output array and
/// output map. The body digest was computed independently with Python's
/// hashlib.blake2b(body, digest_size=32).
#[test]
fn indefinite_containers_preserve_the_signed_body() {
    let body = hex::decode(concat!(
        "bf00d901029f9f5820",
        "1111111111111111111111111111111111111111111111111111111111111111",
        "19ffffffff019fbf00581d61",
        "22222222222222222222222222222222222222222222222222222222",
        "011a000f4240ffff021a00029810ff"
    ))
    .unwrap();
    let mut raw = vec![0x9f];
    raw.extend_from_slice(&body);
    raw.extend_from_slice(&[0xbf, 0xff, 0xf5, 0xf6, 0xff]);
    let mut tx = CardanoTx::from_bytes(&raw).unwrap();
    assert_eq!(tx.inputs, [CardanoInput::new([0x11; 32], 65535)]);
    assert_eq!(tx.outputs[0].amount, 1_000_000);
    assert_eq!(tx.fee, 170_000);
    assert_eq!(
        tx.hash().unwrap(),
        h("431ec1c4bffd347af2d89d7ef7c4aac342c77fbf1641832d80665c763fb91e2e")
    );
    tx.sign(&[[7; 32]]).unwrap();
    let signed = CardanoTx::from_bytes(&tx.to_bytes().unwrap()).unwrap();
    signed.verify().unwrap();
    assert_eq!(signed.body_bytes().unwrap(), body);
    for n in 0..raw.len() {
        assert!(
            CardanoTx::from_bytes(&raw[..n]).is_err(),
            "prefix length {n}"
        );
    }
    raw.push(0xff);
    assert_eq!(
        CardanoTx::from_bytes(&raw).map(drop),
        Err(Error::TrailingData)
    );
}

#[test]
fn invalid_wire_fields_are_not_presented_as_valid() {
    for bad in [
        "82a0a0", // no required fields
        "82a201800200a0",
        "82a200800200a0",
        "82a200800180a0",
        "84a3008001800200a000f6",       // non-boolean validity flag
        "82a300818241110001800200a0",   // one-byte input id
        "82a3008001800200a10081824040", // malformed vkey witness
        "82bf0080018002000201ffa0",     // duplicate fee in an indefinite map
    ] {
        assert!(
            CardanoTx::from_bytes(&hex::decode(bad).unwrap()).is_err(),
            "{bad}"
        );
    }
    let names = Cbor::Map(vec![(Cbor::Bytes(vec![]), Cbor::Uint(1)); 2]);
    let duplicate_names = [(Cbor::Bytes(vec![7; 28]), names)];
    assert_eq!(flatten_assets(&duplicate_names), Err(Error::DuplicateKey));
    assert!(mint_from_cbor(&Cbor::Map(duplicate_names.to_vec())).is_none());
    let duplicate_policies = vec![(Cbor::Bytes(vec![7; 28]), Cbor::Map(vec![])); 2];
    assert_eq!(
        flatten_assets(&duplicate_policies),
        Err(Error::DuplicateKey)
    );
}

#[test]
fn input_and_asset_bounds_round_trip() {
    let mut tx = CardanoTx::new(
        vec![CardanoInput::new([0x11; 32], 0)],
        vec![CardanoOutput::new([0x61; 29], 1_000_000)],
        170_000,
    );
    tx.outputs[0].assets.push(CardanoAsset {
        policy_id: vec![7; 28],
        asset_name: vec![],
        amount: 1,
    });
    for (i, amount) in [
        1u64,
        23,
        24,
        255,
        256,
        65535,
        65536,
        u32::MAX as u64 + 1,
        u64::MAX,
    ]
    .into_iter()
    .enumerate()
    {
        tx.inputs[0].index = amount.min(65535);
        tx.outputs[0].assets[0].amount = amount;
        tx.outputs[0].assets[0].asset_name = vec![0xff; i * 4];
        let raw = tx.to_bytes().unwrap();
        let parsed = CardanoTx::from_bytes(&raw).unwrap();
        assert_eq!(parsed.inputs, tx.inputs);
        assert_eq!(parsed.outputs, tx.outputs);
        assert_eq!(parsed.to_bytes().unwrap(), raw);
    }
    for (edit, expected) in [
        (
            (|tx| tx.inputs[0].index += 1) as fn(&mut CardanoTx),
            Error::Overflow,
        ),
        (
            |tx| tx.inputs.push(tx.inputs[0].clone()),
            Error::DuplicateKey,
        ),
        (
            |tx| tx.outputs[0].assets[0].asset_name.push(0),
            Error::InvalidLength,
        ),
        (
            |tx| tx.outputs[0].assets[0].policy_id.clear(),
            Error::InvalidLength,
        ),
        (
            |tx| tx.outputs[0].assets[0].amount = 0,
            Error::InvalidAmount,
        ),
        (|tx| tx.network_id = Some(2), Error::UnsupportedNetwork),
    ] {
        let mut bad = tx.clone();
        edit(&mut bad);
        assert_eq!(bad.sign_bytes(), Err(expected));
    }
}

#[test]
fn checked_output_extras_bound_indices_before_allocation() {
    let tx = CardanoTx::new(
        vec![CardanoInput::new([0x11; 32], 0)],
        vec![CardanoOutput::new([0x61; 29], 1_000_000)],
        170_000,
    );
    let extra = CardanoOutputExtra {
        datum: Some(CardanoDatum::Hash([1; 32])),
        ..Default::default()
    };
    for index in [1, usize::MAX] {
        assert_eq!(
            tx.clone().try_with_output_extra(index, extra.clone()).err(),
            Some(Error::InvalidData)
        );
    }
    let checked = tx.clone().try_with_output_extra(0, extra.clone()).unwrap();
    assert_eq!(
        checked.to_bytes(),
        tx.with_output_extra(0, extra).to_bytes()
    );
}

#[test]
fn signing_failure_preserves_existing_witnesses() {
    struct FailingSigner;
    impl CardanoSigner for FailingSigner {
        fn cardano_public_key(&self) -> [u8; 32] {
            [0; 32]
        }
        fn sign_cardano(&self, _: &[u8]) -> Result<[u8; 64], SignerError> {
            Err(SignerError)
        }
    }
    let mut tx = CardanoTx::new(
        vec![CardanoInput::new([0x11; 32], 0)],
        vec![CardanoOutput::new([0x61; 29], 1_000_000)],
        170_000,
    );
    tx.sign(&[[3; 32]]).unwrap();
    let before = tx.to_bytes().unwrap();
    let signer = StdEd25519Signer { seed: [7; 32] };
    assert_eq!(tx.sign_with(&[&signer, &FailingSigner]), Err(Error::Signer));
    assert_eq!(tx.to_bytes().unwrap(), before);
    tx.witnesses[0].signature.pop();
    assert_eq!(tx.to_bytes(), Err(Error::InvalidLength));
}

struct Vector {
    txid: &'static str,
    raw: &'static str,
}

const STAKE_REGISTER_DELEGATE_VOTE: Vector = Vector {
    txid: "6f6698e7242a62b866f63a20deef6521fce331e5f606968f3748d73999e67b2c",
    raw: include_str!("../../testdata/cardano/stake_register_delegate_vote.hex"),
};
const STAKE_DELEGATION: Vector = Vector {
    txid: "804911b3f418b5ea4be76316c9a46c65a4c8f1119fefb416e358a0fed8c5e37a",
    raw: include_str!("../../testdata/cardano/stake_delegation.hex"),
};
const VOTE_DELEGATION: Vector = Vector {
    txid: "5e95d7833fecb63cebf421a846e906ffa8ca505fbdd7a36bf3274afbba6cd8da",
    raw: include_str!("../../testdata/cardano/vote_delegation.hex"),
};
const WITHDRAWAL: Vector = Vector {
    txid: "df0e46b460f58be2dc70859f7c22c0d6db5e64977ad82b4e5c30289762310559",
    raw: include_str!("../../testdata/cardano/withdrawal.hex"),
};
const UNREGISTER_WITHDRAWAL: Vector = Vector {
    txid: "6945ca7b7d3f6bb2bcf48bffc1a4252ca7ee9aa787d7c4884eb41f46c24981f2",
    raw: include_str!("../../testdata/cardano/unregister_withdrawal.hex"),
};
const MINT_METADATA: Vector = Vector {
    txid: "dc3df405f43433ac3b678e106e685c1fbe31317470f27e7eb98ad9cd9fa8da5e",
    raw: include_str!("../../testdata/cardano/mint_metadata.hex"),
};

const ALL: [Vector; 6] = [
    STAKE_REGISTER_DELEGATE_VOTE,
    STAKE_DELEGATION,
    VOTE_DELEGATION,
    WITHDRAWAL,
    UNREGISTER_WITHDRAWAL,
    MINT_METADATA,
];

/// Parses a vector, checking its id, its witnesses and that it serializes
/// back to the same bytes, and that every body field is shown.
fn parse(v: &Vector) -> (CardanoTx, Vec<u8>) {
    let raw = hex::decode(v.raw.trim()).unwrap();
    let tx = CardanoTx::from_bytes(&raw).unwrap();
    assert_eq!(hex::encode(tx.hash().unwrap()), v.txid);
    assert!(!tx.witnesses.is_empty());
    tx.verify().unwrap();
    assert_eq!(tx.to_bytes().unwrap(), raw);
    let parsed = tx.parsed.as_ref().unwrap();
    assert_eq!(parsed.extra_body_keys(), &[] as &[u64], "{}", v.txid);
    (tx, raw)
}

/// Removes the set tags (#6.258), which this crate does not write.
fn untag(c: Cbor) -> Cbor {
    match c {
        Cbor::Tag(258, inner) => untag(*inner),
        Cbor::Array(items) => Cbor::Array(items.into_iter().map(untag).collect()),
        Cbor::Map(entries) => Cbor::Map(
            entries
                .into_iter()
                .map(|(k, v)| (untag(k), untag(v)))
                .collect(),
        ),
        c => c,
    }
}

/// The transaction built anew from the fields of a parsed one writes the
/// same body, but for the set tags.
fn rebuilds(tx: &CardanoTx) {
    let original = tx.parsed.as_ref().unwrap().body();
    let (decoded, _) = Cbor::decode(original).unwrap();
    let rebuilt = CardanoTx {
        parsed: None,
        ..tx.clone()
    };
    assert_eq!(
        hex::encode(rebuilt.body_bytes().unwrap()),
        hex::encode(untag(decoded).encode())
    );
}

#[test]
fn mainnet_vectors_round_trip() {
    for v in &ALL {
        parse(v);
    }
}

/// A wallet's first delegation, in Conway: register the stake key with its
/// deposit, delegate to a pool and the vote to always abstain, witnessed by
/// the payment key and the stake key.
#[test]
fn mainnet_register_delegate_vote() {
    let (tx, _) = parse(&STAKE_REGISTER_DELEGATE_VOTE);
    let credential = key("a1baee27e5f89b730a5a223d8d678e4f7cb1495aecd681a2eeea2e8f");
    assert_eq!(
        tx.certificates,
        [
            CardanoCertificate::Registration {
                credential,
                deposit: 2_000_000
            },
            CardanoCertificate::StakeDelegation {
                credential,
                pool: h("42c3740db23c3fc36cb9f63aa8070ec01417b4d22893463c8c8a21d4"),
            },
            CardanoCertificate::VoteDelegation {
                credential,
                drep: CardanoDrep::AlwaysAbstain,
            },
        ]
    );
    // one witness is the stake key's
    assert_eq!(tx.witnesses.len(), 2);
    let signers: Vec<_> = tx
        .witnesses
        .iter()
        .map(|w| CardanoCredential::KeyHash(cardano_key_hash(&w.vkey)))
        .collect();
    assert!(signers.contains(&credential));
    // and the stake part of the address paid to
    assert_eq!(
        tx.outputs[0].address[29..],
        h::<28>("a1baee27e5f89b730a5a223d8d678e4f7cb1495aecd681a2eeea2e8f")
    );
    assert_eq!((tx.fee, tx.ttl), (192_473, 205_532_226));
    assert!(tx.withdrawals.is_empty() && tx.mint.is_empty() && tx.metadata.is_empty());
    rebuilds(&tx);
}

#[test]
fn mainnet_stake_delegation() {
    let (tx, _) = parse(&STAKE_DELEGATION);
    assert_eq!(
        tx.certificates,
        [CardanoCertificate::StakeDelegation {
            credential: key("7be7d678017b7d47ff56bc5b45a595fd96d28ae1984edcc3e180ec2d"),
            pool: h("0dcdad0199b12e35c4d0485e2ded22fcfcad57d402c0174599b69329"),
        }]
    );
    rebuilds(&tx);
}

#[test]
fn mainnet_vote_delegation() {
    let (tx, _) = parse(&VOTE_DELEGATION);
    assert_eq!(
        tx.certificates,
        [CardanoCertificate::VoteDelegation {
            credential: key("eb10c9161326821ba261e6400a97744ac9569711aae8d9a4bb9acfbd"),
            drep: CardanoDrep::AlwaysAbstain,
        }]
    );
    rebuilds(&tx);
}

#[test]
fn mainnet_withdrawal() {
    let (tx, _) = parse(&WITHDRAWAL);
    assert!(tx.certificates.is_empty());
    assert_eq!(
        tx.withdrawals,
        [CardanoWithdrawal::new(
            hex::decode("e184c6890f0a3fa8862bda561f0498bdb25942266e617829b17bc6ffca").unwrap(),
            75_356_382
        )]
    );
    // the reward address is the stake1... address of the key hash
    let stake: [u8; 28] = h("84c6890f0a3fa8862bda561f0498bdb25942266e617829b17bc6ffca");
    let stake = cardano_reward_address(&stake, "cardano").unwrap();
    assert!(stake.starts_with("stake1"));
    assert_eq!(
        parse_cardano_address(&stake).unwrap().bytes(),
        &tx.withdrawals[0].reward_address[..]
    );
    rebuilds(&tx);
}

#[test]
fn mainnet_unregister_withdrawal() {
    let (tx, _) = parse(&UNREGISTER_WITHDRAWAL);
    let credential = key("d032b5935818d70c6d910ad9c3c407ba8fa3ec16c3296ad9b6640079");
    assert_eq!(
        tx.certificates,
        [CardanoCertificate::Unregistration {
            credential,
            refund: 2_000_000
        }]
    );
    assert_eq!(
        tx.withdrawals,
        [CardanoWithdrawal::new(
            hex::decode("e1d032b5935818d70c6d910ad9c3c407ba8fa3ec16c3296ad9b6640079").unwrap(),
            1_082_786_334
        )]
    );
    // no ttl
    assert_eq!(tx.ttl, 0);
    rebuilds(&tx);
}

/// A CIP-25 NFT minted under a one-key native script policy, with its
/// metadata in Alonzo-form auxiliary data.
#[test]
fn mainnet_mint_metadata() {
    let (tx, raw) = parse(&MINT_METADATA);
    let policy = "5730fc608aa5503cd422890219d6b18c05eb65c9e34ad46b6e5b58e6";
    assert_eq!(
        tx.mint,
        [CardanoMint::new(
            hex::decode(policy).unwrap(),
            *b"10USD139",
            1
        )]
    );
    // the policy is the script in the witness set
    let script = CardanoNativeScript::All(vec![CardanoNativeScript::PubKey(h(
        "63ee083d73a62ecc0036a75902e74d8198dd6a844177b25c9d8240a0",
    ))]);
    assert_eq!(tx.native_scripts, core::slice::from_ref(&script));
    assert_eq!(hex::encode(script.hash()), policy);
    // and its key signed
    assert!(
        tx.witnesses
            .iter()
            .any(|w| hex::encode(cardano_key_hash(&w.vkey))
                == "63ee083d73a62ecc0036a75902e74d8198dd6a844177b25c9d8240a0")
    );

    // the body commits to the auxiliary data, which is the last item
    let aux = tx.parsed.as_ref().unwrap().auxiliary_data().unwrap();
    assert_eq!(aux, &split_array_items(&raw).unwrap()[3][..]);
    assert_eq!(tx.auxiliary_data().unwrap().as_deref(), Some(aux));
    assert_eq!(
        hex::encode(blake2b_256(aux)),
        "72c1780b72bd8fd60987ede61738ac4323d6ee1065cdd90b19322c276c4397eb"
    );

    // CIP-25: {721: {"version": "1.0", policy: {name: {...}}}}
    let [(721, CardanoMetadatum::Map(nft))] = &tx.metadata[..] else {
        panic!("{:?}", tx.metadata)
    };
    assert_eq!(
        nft[0],
        (
            CardanoMetadatum::text("version"),
            CardanoMetadatum::text("1.0")
        )
    );
    let (CardanoMetadatum::Text(policy_key), CardanoMetadatum::Map(assets)) = &nft[1] else {
        panic!()
    };
    assert_eq!(policy_key, policy);
    let (name, CardanoMetadatum::Map(fields)) = &assets[0] else {
        panic!()
    };
    assert_eq!(name, &CardanoMetadatum::text("10USD139"));
    assert!(fields.contains(&(
        CardanoMetadatum::text("image"),
        CardanoMetadatum::text("ipfs://QmRuaYjsr8bjYXtCJBK92v1i5whs43bHv7HmyzkJ63WuMo")
    )));
}

/// Fields of a parsed transaction are a view of its body, its auxiliary data
/// and its witness set: changing them does not get another transaction
/// signed or serialized in its name.
#[test]
fn parsed_fields_must_match() {
    let (tx, _) = parse(&MINT_METADATA);
    let edits: [fn(&mut CardanoTx); 6] = [
        |tx| tx.mint[0].amount = 2,
        |tx| tx.metadata.clear(),
        |tx| tx.validity_start = Some(1),
        |tx| tx.network_id = Some(1),
        |tx| tx.required_signers.push([0; 28]),
        |tx| tx.withdrawals.push(CardanoWithdrawal::new([0xe1; 29], 1)),
    ];
    for edit in edits {
        let mut edited = tx.clone();
        edit(&mut edited);
        assert_eq!(edited.hash().err(), Some(Error::UnsupportedField));
        assert_eq!(edited.to_bytes().err(), Some(Error::UnsupportedField));
    }
    // native scripts are not in the body: the transaction keeps its id, but
    // is not serialized with other scripts than its own
    let mut edited = tx.clone();
    edited.native_scripts.clear();
    assert_eq!(edited.hash(), tx.hash());
    assert_eq!(edited.to_bytes().err(), Some(Error::UnsupportedField));

    let (tx, _) = parse(&STAKE_REGISTER_DELEGATE_VOTE);
    let mut edited = tx.clone();
    edited.certificates.pop();
    assert_eq!(edited.hash().err(), Some(Error::UnsupportedField));
}

/// The staking flow of the module documentation, end to end, rebuilt from
/// the mainnet transaction's fields: the same body, and the payment and
/// stake keys both sign it.
#[test]
fn staking_flow() {
    let (payment, stake) = ([0x51u8; 32], [0x52u8; 32]);
    let stake_hash = cardano_key_hash(&ed25519::public_from_seed(&stake));
    let credential = CardanoCredential::KeyHash(stake_hash);
    let pool = [0x42; 28];
    let mut tx = CardanoTx::new(
        vec![CardanoInput::new([0x11; 32], 0)],
        vec![CardanoOutput::new(vec![0x61; 29], 7_800_000)],
        200_000,
    )
    .with_ttl(150_000_000)
    .with_certificate(CardanoCertificate::Registration {
        credential,
        deposit: 2_000_000,
    })
    .with_certificate(CardanoCertificate::StakeDelegation { credential, pool })
    .with_certificate(CardanoCertificate::VoteDelegation {
        credential,
        drep: CardanoDrep::AlwaysAbstain,
    });
    tx.sign(&[payment, stake]).unwrap();
    tx.verify().unwrap();
    let signed = tx.to_bytes().unwrap();
    let parsed = CardanoTx::from_bytes(&signed).unwrap();
    parsed.verify().unwrap();
    assert_eq!(parsed.certificates, tx.certificates);
    assert_eq!(parsed.hash(), tx.hash());
    assert_eq!(parsed.to_bytes().unwrap(), signed);
    assert!(parsed.parsed.as_ref().unwrap().extra_body_keys().is_empty());
    assert_eq!(
        cardano_key_hash(&parsed.witnesses[1].vkey),
        stake_hash,
        "the stake key signs"
    );

    // the body is what the mainnet transaction's fields give
    let (mainnet, _) = parse(&STAKE_REGISTER_DELEGATE_VOTE);
    let mut built = CardanoTx::new(mainnet.inputs.clone(), mainnet.outputs.clone(), mainnet.fee)
        .with_ttl(mainnet.ttl);
    for c in &mainnet.certificates {
        built = built.with_certificate(c.clone());
    }
    let (decoded, _) = Cbor::decode(mainnet.parsed.as_ref().unwrap().body()).unwrap();
    assert_eq!(built.body_bytes().unwrap(), untag(decoded).encode());

    // withdrawing the rewards, from the mainnet withdrawal's fields
    let (mainnet, _) = parse(&WITHDRAWAL);
    let built = CardanoTx::new(mainnet.inputs.clone(), mainnet.outputs.clone(), mainnet.fee)
        .with_ttl(mainnet.ttl)
        .with_withdrawal(mainnet.withdrawals[0].clone());
    let (decoded, _) = Cbor::decode(mainnet.parsed.as_ref().unwrap().body()).unwrap();
    assert_eq!(built.body_bytes().unwrap(), untag(decoded).encode());
}

/// Every certificate, credential and DRep form survives a round trip, in
/// the CDDL's encoding.
#[test]
fn certificates_round_trip() {
    let k = CardanoCredential::KeyHash([1; 28]);
    let s = CardanoCredential::ScriptHash([2; 28]);
    let anchor = Some(CardanoAnchor::new("https://example.com/drep.json", [3; 32]));
    let pool = [4; 28];
    use CardanoCertificate as C;
    let certificates = vec![
        C::StakeRegistration(k),
        C::StakeDeregistration(s),
        C::StakeDelegation {
            credential: k,
            pool,
        },
        C::PoolRetirement { pool, epoch: 700 },
        C::Registration {
            credential: s,
            deposit: 2_000_000,
        },
        C::Unregistration {
            credential: k,
            refund: 2_000_000,
        },
        C::VoteDelegation {
            credential: k,
            drep: CardanoDrep::KeyHash([5; 28]),
        },
        C::VoteDelegation {
            credential: k,
            drep: CardanoDrep::ScriptHash([6; 28]),
        },
        C::VoteDelegation {
            credential: k,
            drep: CardanoDrep::AlwaysNoConfidence,
        },
        C::StakeVoteDelegation {
            credential: k,
            pool,
            drep: CardanoDrep::AlwaysAbstain,
        },
        C::StakeRegistrationDelegation {
            credential: k,
            pool,
            deposit: 1,
        },
        C::VoteRegistrationDelegation {
            credential: k,
            drep: CardanoDrep::AlwaysAbstain,
            deposit: 1,
        },
        C::StakeVoteRegistrationDelegation {
            credential: k,
            pool,
            drep: CardanoDrep::AlwaysAbstain,
            deposit: 1,
        },
        C::AuthCommitteeHot { cold: k, hot: s },
        C::ResignCommitteeCold {
            cold: s,
            anchor: None,
        },
        C::DrepRegistration {
            credential: k,
            deposit: 500_000_000,
            anchor: anchor.clone(),
        },
        C::DrepUnregistration {
            credential: k,
            refund: 500_000_000,
        },
        C::DrepUpdate {
            credential: k,
            anchor,
        },
    ];
    // spot checks of the encoding, from the CDDL
    assert_eq!(
        hex::encode(certificates[13].to_cbor().unwrap().encode()),
        format!("830e8200581c{}8201581c{}", "01".repeat(28), "02".repeat(28))
    );
    assert_eq!(
        hex::encode(certificates[9].to_cbor().unwrap().encode()),
        format!("840a8200581c{}581c{}8102", "01".repeat(28), "04".repeat(28))
    );

    let mut tx = CardanoTx::new(
        vec![CardanoInput::new([0x11; 32], 0)],
        vec![CardanoOutput::new(vec![0x61; 29], 1_000_000)],
        200_000,
    );
    tx.certificates = certificates.clone();
    tx.sign(&[[9; 32]]).unwrap();
    let parsed = CardanoTx::from_bytes(&tx.to_bytes().unwrap()).unwrap();
    assert_eq!(parsed.certificates, certificates);
    assert!(parsed.parsed.as_ref().unwrap().extra_body_keys().is_empty());
    parsed.verify().unwrap();

    // too long a URL
    tx.certificates = vec![C::DrepUpdate {
        credential: k,
        anchor: Some(CardanoAnchor::new("x".repeat(129), [0; 32])),
    }];
    assert_eq!(tx.body_bytes().err(), Some(Error::InvalidLength));
}

/// Metadata, mint, native scripts, required signers, network id and the
/// validity start of a transaction that was built.
#[test]
fn metadata_mint_and_scripts() {
    let key = [0x61u8; 32];
    let key_hash = cardano_key_hash(&ed25519::public_from_seed(&key));
    let policy = CardanoNativeScript::AtLeast {
        required: 1,
        scripts: vec![
            CardanoNativeScript::PubKey(key_hash),
            CardanoNativeScript::All(vec![
                CardanoNativeScript::InvalidBefore(10),
                CardanoNativeScript::Any(vec![CardanoNativeScript::InvalidHereafter(20)]),
            ]),
        ],
    };
    // [3, 1, [[0, h], [1, [[4, 10], [2, [[5, 20]]]]]]], 10 being 0x0a and 20 0x14
    assert_eq!(
        hex::encode(policy.to_bytes()),
        format!(
            "830301828200581c{}82018282040a820281820514",
            hex::encode(key_hash)
        )
    );
    let policy_id = policy.hash().to_vec();
    let metadata = CardanoMetadatum::Map(vec![
        (
            CardanoMetadatum::Int(-1),
            CardanoMetadatum::Bytes(vec![1, 2]),
        ),
        (
            CardanoMetadatum::text("n"),
            CardanoMetadatum::List(vec![
                CardanoMetadatum::Int(i128::from(u64::MAX)),
                CardanoMetadatum::Int(-i128::from(u64::MAX) - 1),
            ]),
        ),
    ]);
    let mut tx = CardanoTx::new(
        vec![CardanoInput::new([0x11; 32], 0)],
        vec![CardanoOutput::new(vec![0x61; 29], 1_000_000)],
        200_000,
    )
    .with_validity_start(10)
    .with_mint(CardanoMint::new(policy_id.clone(), *b"A", 5))
    .with_mint(CardanoMint::new(policy_id.clone(), *b"B", -3))
    .with_native_script(policy.clone())
    .with_metadata(674, metadata.clone())
    .with_required_signer(key_hash)
    .with_network_id(1);
    tx.sign(&[key]).unwrap();
    let signed = tx.to_bytes().unwrap();
    let items = split_array_items(&signed).unwrap();
    // the metadata map, as Shelley-form auxiliary data
    let aux = tx.auxiliary_data().unwrap().unwrap();
    assert_eq!(items[3], aux);
    assert_eq!(&aux[..4], &[0xa1, 0x19, 0x02, 0xa2]); // {674: ...}
    // and its hash in the body
    let (body, _) = Cbor::decode(&items[0]).unwrap();
    let body = body.as_map().unwrap();
    assert!(body.contains(&(Cbor::Uint(7), Cbor::Bytes(blake2b_256(&aux).to_vec()))));
    // the burn is a negative integer
    assert!(items[0].windows(3).any(|w| w == [0x41, b'B', 0x22]));

    let parsed = CardanoTx::from_bytes(&signed).unwrap();
    parsed.verify().unwrap();
    assert!(parsed.parsed.as_ref().unwrap().extra_body_keys().is_empty());
    assert_eq!(parsed.metadata, [(674, metadata)]);
    assert_eq!(parsed.mint, tx.mint);
    assert_eq!(parsed.native_scripts, [policy]);
    assert_eq!(parsed.required_signers, [key_hash]);
    assert_eq!(parsed.network_id, Some(1));
    assert_eq!(parsed.validity_start, Some(10));
    assert_eq!(parsed.to_bytes().unwrap(), signed);
    assert_eq!(
        CardanoTx {
            parsed: None,
            ..parsed
        }
        .to_bytes()
        .unwrap(),
        signed
    );

    // what the ledger would not take
    type Edit = fn(&mut CardanoTx);
    let bad: [(Edit, Error); 7] = [
        (|tx| tx.mint[0].amount = -5, Error::InvalidAmount),
        (
            |tx| {
                tx.mint[0].policy_id.pop();
            },
            Error::InvalidLength,
        ),
        (|tx| tx.mint[1].amount = i64::MAX, Error::Overflow),
        (
            |tx| tx.metadata[0].1 = CardanoMetadatum::Bytes(vec![0; 65]),
            Error::InvalidLength,
        ),
        (
            |tx| tx.metadata[0].1 = CardanoMetadatum::Int(i128::from(u64::MAX) + 1),
            Error::Overflow,
        ),
        (
            |tx| tx.metadata.push(tx.metadata[0].clone()),
            Error::DuplicateKey,
        ),
        (
            |tx| {
                let w = CardanoWithdrawal::new([0xe1; 29], 1);
                tx.withdrawals = vec![w.clone(), w];
            },
            Error::DuplicateKey,
        ),
    ];
    for (edit, err) in bad {
        let mut tx = CardanoTx {
            mint: vec![
                CardanoMint::new(policy_id.clone(), *b"A", 5),
                CardanoMint::new(policy_id.clone(), *b"A", 5),
            ],
            ..tx.clone()
        };
        tx.witnesses.clear();
        edit(&mut tx);
        assert_eq!(tx.to_bytes().err(), Some(err));
    }
}

/// Certificates and auxiliary data this crate does not model stay in the
/// transaction as they are, and are flagged.
#[test]
fn unmodelled_fields_are_kept() {
    // auxiliary data with a native script besides the metadata (Allegra
    // form): [{1: 1}, [[5, 100]]]
    let aux = hex::decode("82a101018182051864").unwrap();
    let body = Cbor::Map(vec![
        (
            Cbor::Uint(0),
            Cbor::Array(vec![Cbor::Array(vec![
                Cbor::Bytes(vec![0x11; 32]),
                Cbor::Uint(0),
            ])]),
        ),
        (
            Cbor::Uint(1),
            Cbor::Array(vec![Cbor::Array(vec![
                Cbor::Bytes(vec![0x61; 29]),
                Cbor::Uint(1_000_000),
            ])]),
        ),
        (Cbor::Uint(2), Cbor::Uint(200_000)),
        (
            Cbor::Uint(4),
            Cbor::Array(vec![
                CardanoCertificate::StakeRegistration(CardanoCredential::KeyHash([1; 28]))
                    .to_cbor()
                    .unwrap(),
                // a pool registration, or here only its kind: anything this
                // crate does not decode
                Cbor::Array(vec![Cbor::Uint(3), Cbor::Uint(0)]),
            ]),
        ),
        (Cbor::Uint(7), Cbor::Bytes(blake2b_256(&aux).to_vec())),
    ])
    .encode();
    let mut raw = vec![0x84];
    raw.extend_from_slice(&body);
    raw.extend_from_slice(&[0xa0, 0xf5]);
    raw.extend_from_slice(&aux);
    let tx = CardanoTx::from_bytes(&raw).unwrap();
    let parsed = tx.parsed.as_ref().unwrap();
    assert_eq!(parsed.extra_body_keys(), &[4, 7]);
    assert_eq!(parsed.auxiliary_data(), Some(&aux[..]));
    assert!(tx.certificates.is_empty());
    assert!(tx.metadata.is_empty());
    assert_eq!(tx.hash().unwrap(), blake2b_256(&body));
    assert_eq!(tx.to_bytes().unwrap(), raw);

    // auxiliary data of metadata alone is shown, even though the body's
    // hash is that of other data
    let aux = hex::decode("82a1010180").unwrap();
    let mut raw = raw[..1 + body.len() + 2].to_vec();
    raw.extend_from_slice(&aux);
    let tx = CardanoTx::from_bytes(&raw).unwrap();
    assert_eq!(tx.metadata, [(1, CardanoMetadatum::Int(1))]);
    // which stays flagged
    assert_eq!(tx.parsed.as_ref().unwrap().extra_body_keys(), &[4, 7]);
}

/// Outputs in the post-Alonzo map form, with an inline datum in Plutus data
/// (indefinite-length) and a script reference, are parsed for their address
/// and value.
#[test]
fn map_form_outputs() {
    let address = hex::decode(
        "71".to_string() + &"ab".repeat(28), // script enterprise address
    )
    .unwrap();
    let output = [
        "a4",
        "00581d",
        &hex::encode(&address),
        "01821a001e8480a1581c",
        &"cd".repeat(28),
        "a1414101",
        "02",
        // 2: [1, #6.24(h'd8799f01ff')], an inline datum: Constr 0 [_ 1]
        "8201d81845d8799f01ff",
        // 3: #6.24(h'82008200581c..'): a reference to a native script
        "03d8185822",
        "8200",
        "8200581c",
        &"ef".repeat(28),
    ]
    .concat();
    let body = format!(
        "a3008182582011{}000181{}021a00030d40",
        "11".repeat(31),
        output
    );
    let raw = hex::decode(format!("84{body}a0f5f6")).unwrap();
    let tx = CardanoTx::from_bytes(&raw).unwrap();
    assert_eq!(tx.outputs[0].address, address);
    assert_eq!(tx.outputs[0].amount, 2_000_000);
    assert_eq!(
        tx.outputs[0].assets,
        [CardanoAsset {
            policy_id: vec![0xcd; 28],
            asset_name: b"A".to_vec(),
            amount: 1,
        }]
    );
    assert_eq!(tx.to_bytes().unwrap(), raw);
    // a key the CDDL does not have
    let raw = hex::decode(format!("84{}a0f5f6", body.replace("a400581d", "a404581d"))).unwrap();
    assert_eq!(
        CardanoTx::from_bytes(&raw).map(drop),
        Err(Error::InvalidData)
    );
}

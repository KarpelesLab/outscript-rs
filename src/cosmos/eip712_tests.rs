//! Injective EIP-712 transactions against mainnet ones: read from the
//! public LCD `injective-rest.publicnode.com` on 2026-12-13
//! (`GET /cosmos/tx/v1beta1/txs?query=message.action=...` to find them,
//! `GET /cosmos/base/tendermint/v1beta1/blocks/{height}` for the raw bytes,
//! `GET /cosmos/auth/v1beta1/accounts/{address}` for the account numbers).
//! Two sign in `SIGN_MODE_LEGACY_AMINO_JSON` (the Ethermint typed data),
//! two in `SIGN_MODE_EIP712_V2`; all four carry an
//! `ExtensionOptionsWeb3Tx` for EVM chain 1.

use super::*;

struct Vector {
    hash: &'static str,
    height: u64,
    account_number: u64,
    signer: &'static str,
    tx: &'static str,
}

const VECTORS: &[Vector] = &[
    Vector {
        hash: "B112B02A583C93731F3601E0A5CCF96BED5367F12D50EFBC3FDD571FB03AAA0B",
        height: 195718319,
        account_number: 1349240,
        signer: "inj1dcwrlhgwujsj84ga6lwdx5kpvxh5kq06s6tvyf",
        tx: "CqsCCqQBCiMvY29zbW9zLnN0YWtpbmcudjFiZXRhMS5Nc2dEZWxlZ2F0ZRJ9CippbmoxZGN3cmxoZ3d1anNqODRnYTZsd2R4NWtwdnhoNWtxMDZzNnR2eWYSMWluanZhbG9wZXIxOWE3N2R6bTJscnh0MmdlaHFjYTNueXpxMDc3a3E3cXNndm1ycDQaHAoDaW5qEhU2NjEzNzAwMDAwMDAwMDAwMDAwMDAY/////////w/6P3gKLy9pbmplY3RpdmUudHlwZXMudjFiZXRhMS5FeHRlbnNpb25PcHRpb25zV2ViM1R4EkUIARpBHDzRosLV7uAkM58/vcEabH9ochOj0ryhaW3Try2WLUpVrwJRdcvsS+QOYIsYhYcWwVbjhNEt4I8kt6BRsiQq4xsSfgpeClQKLS9pbmplY3RpdmUuY3J5cHRvLnYxYmV0YTEuZXRoc2VjcDI1NmsxLlB1YktleRIjCiED+l79ElD+FvpUCKn0Nb0ktTRJ6Pn9VktI4x0JrISacBMSBAoCCH8YMhIcChYKA2luahIPMzM4MjcxMDAwMDAwMDAwEN/SFBpBHDzRosLV7uAkM58/vcEabH9ochOj0ryhaW3Try2WLUpVrwJRdcvsS+QOYIsYhYcWwVbjhNEt4I8kt6BRsiQq4xs=",
    },
    Vector {
        hash: "3B62D406DC836F3AF755AFF78FF661CC8901FCEEC7B81F881A5D74AB48C741C9",
        height: 195718000,
        account_number: 22735,
        signer: "inj1r7prrm6saxwnvx6j223yashvgs59xelp3dn8vm",
        tx: "CqECCpoBCjcvY29zbW9zLmRpc3RyaWJ1dGlvbi52MWJldGExLk1zZ1dpdGhkcmF3RGVsZWdhdG9yUmV3YXJkEl8KKmluajFyN3Bycm02c2F4d252eDZqMjIzeWFzaHZnczU5eGVscDNkbjh2bRIxaW5qdmFsb3BlcjFlc3VkMDl6czU3NTRnNW5sa21yZ3hzZmRqMjc2eG02NGNnbWQzdxj/////////D/o/eAovL2luamVjdGl2ZS50eXBlcy52MWJldGExLkV4dGVuc2lvbk9wdGlvbnNXZWIzVHgSRQgBGkFxdMlkYG4QNKlkfw8ajx2Mbj70cn3Y5lJSgQ/CnJg+xWE4jamSlw7/4kOt60CttanXL8GmjXRBUsUYpXqHeLoqGxJ/Cl8KVAotL2luamVjdGl2ZS5jcnlwdG8udjFiZXRhMS5ldGhzZWNwMjU2azEuUHViS2V5EiMKIQIE/QBzgqhFwQ5dtyxv8iM39AZ+nsHAmxpApaIgpuuQcBIECgIIfxjJARIcChYKA2luahIPMTI1OTg5NTAwMDAwMDAwEMuwDxpBcXTJZGBuEDSpZH8PGo8djG4+9HJ92OZSUoEPwpyYPsVhOI2pkpcO/+JDretArbWp1y/Bpo10QVLFGKV6h3i6Khs=",
    },
    Vector {
        hash: "5C58522733E4FB4D0E0DF7DBEAC1FD867ED544182F65F8747385A4F2D6C97562",
        height: 195721540,
        account_number: 1203,
        signer: "inj1dg624dx4lu0znl3j9xnmr6sg0llla3trw07uk9",
        tx: "CuIBCqIBCiMvY29zbW9zLnN0YWtpbmcudjFiZXRhMS5Nc2dEZWxlZ2F0ZRJ7CippbmoxZGc2MjRkeDRsdTB6bmwzajl4bm1yNnNnMGxsbGEzdHJ3MDd1azkSMWluanZhbG9wZXIxM3Ywc3VscHBjOHBndGs0OTA3cDN2YXFncTU0dnlsOXlxbWY3YXYaGgoDaW5qEhMyOTU3NTEwNjE4MjcyODg0MDAwGPjyqV36PzUKLy9pbmplY3RpdmUudHlwZXMudjFiZXRhMS5FeHRlbnNpb25PcHRpb25zV2ViM1R4EgIIARJ/CmAKVAotL2luamVjdGl2ZS5jcnlwdG8udjFiZXRhMS5ldGhzZWNwMjU2azEuUHViS2V5EiMKIQMs5deDGzfBWMTlttQIrNbEhU00TYiGLvBBdxxG15QisRIFCgMIgAEYqQISGwoVCgNpbmoSDjQ4MzkyOTYwMDAwMDAwEPi6EhpBmKx0Q8oxuuZZvCnhm0ptAjYylHTy7utg5+NPK4Q2p1QKJyo7ovlXoafSPhPOYSPjg6P7ymmfINgKb4rrjE6tQRw=",
    },
    Vector {
        hash: "8F69ED0B1E2C8268B827942546FF0A864995C872964C13CC02C5EE2B7842D281",
        height: 195734300,
        account_number: 1667439,
        signer: "inj17ga45p0kvfeeu59069vwxemr2d2p30cudx9rxn",
        tx: "CtoBCpoBCjcvY29zbW9zLmRpc3RyaWJ1dGlvbi52MWJldGExLk1zZ1dpdGhkcmF3RGVsZWdhdG9yUmV3YXJkEl8KKmluajE3Z2E0NXAwa3ZmZWV1NTkwNjl2d3hlbXIyZDJwMzBjdWR4OXJ4bhIxaW5qdmFsb3BlcjFmZnNkdWdyaGZ6ZHl4bHRqdmU4djY4bjZhYXp5YzZwOTd1aGZuMBjJ1qpd+j81Ci8vaW5qZWN0aXZlLnR5cGVzLnYxYmV0YTEuRXh0ZW5zaW9uT3B0aW9uc1dlYjNUeBICCAESfwpgClQKLS9pbmplY3RpdmUuY3J5cHRvLnYxYmV0YTEuZXRoc2VjcDI1NmsxLlB1YktleRIjCiECkVtlhU/bn5jlaWqJ7rjwXJwKNNi5p+jEUuZP7x//GWoSBQoDCIABGOQBEhsKFQoDaW5qEg4zNzk1MjAwMDAwMDAwMBCQvQ4aQSbX0z+v1vSv53IEuHi7AagV3wFvGFgwr7B5cpnjOud6Kq1ddPrUWyhPwhPZyba642zNyeR9+EsRcAfxE4mBpxwb",
    },
];

fn decode(v: &Vector) -> Tx {
    let raw = crate::base64::decode(v.tx).unwrap();
    assert_eq!(core::str::from_utf8(&tx_hash_hex(&raw)).unwrap(), v.hash);
    let tx = Tx::decode(&raw).unwrap_or_else(|e| panic!("{}: {e}", v.hash));
    assert_eq!(tx.encode(), raw, "{}", v.hash);
    tx
}

#[test]
fn mainnet_decode() {
    for (i, v) in VECTORS.iter().enumerate() {
        assert!(v.height > 195_000_000 && v.account_number > 0);
        let tx = decode(v);
        let ext = tx.body.web3_extension().unwrap().unwrap();
        assert_eq!(ext.typed_data_chain_id, 1);
        assert!(ext.fee_payer.is_empty());
        assert_eq!(ext.to_any(), tx.body.extension_options[0]);
        let mode = &tx.auth_info.signer_infos[0].mode_info;
        if i < 2 {
            assert_eq!(*mode, ModeInfo::Single(SIGN_MODE_LEGACY_AMINO_JSON));
            // this wallet also puts the signature in the extension
            assert_eq!(ext.fee_payer_sig, tx.signatures[0]);
        } else {
            assert_eq!(*mode, ModeInfo::Single(SIGN_MODE_EIP712_V2));
            assert!(ext.fee_payer_sig.is_empty());
        }
        assert_eq!(tx.signatures[0].len(), 65);
        // the signer's key makes the signer's address
        let Some(PublicKey::Secp256k1(KeyType::InjectiveSecp256k1, k)) =
            &tx.auth_info.signer_infos[0].public_key
        else {
            panic!("{}: not an Injective key", v.hash)
        };
        let key = crate::crypto::secp256k1::SecpPublicKey::from_sec1(k).unwrap();
        assert_eq!(
            Address::from_public_key("inj", KeyType::InjectiveSecp256k1, &key)
                .unwrap()
                .to_string(),
            v.signer
        );
    }
    // the extension's own codec
    let ext = ExtensionOptionsWeb3Tx::new(1776);
    assert_eq!(ExtensionOptionsWeb3Tx::from_any(&ext.to_any()), Ok(ext));
    assert_eq!(
        ExtensionOptionsWeb3Tx::from_any(&Any::new("/other", std::vec![])),
        Err(Error::UnsupportedField)
    );
}

#[cfg(all(feature = "evm", feature = "serde"))]
mod typed {
    use super::*;
    use crate::crypto::secp256k1::SecpPrivateKey;

    #[test]
    fn mainnet_signatures_verify() {
        for v in VECTORS {
            let tx = decode(v);
            tx.verify(0, "injective-1", v.account_number)
                .unwrap_or_else(|e| panic!("{}: {e}", v.hash));
            assert_eq!(
                tx.verify(0, "injective-1", v.account_number + 1),
                Err(Error::SignatureVerification(0))
            );
            assert_eq!(
                tx.verify(0, "injective-888", v.account_number),
                Err(Error::SignatureVerification(0))
            );
            // the typed data's own recovery agrees with the signer
            let typed = tx
                .eip712_typed_data(0, "injective-1", v.account_number)
                .unwrap();
            let sig = crate::evmmessage::MessageSignature::from_bytes(&tx.signatures[0]).unwrap();
            let address: Address = v.signer.parse().unwrap();
            assert_eq!(typed.recover_address(&sig).unwrap(), address.bytes());
            // a changed memo breaks it
            let mut changed = tx.clone();
            changed.body.memo = "x".into();
            assert_eq!(
                changed.verify(0, "injective-1", v.account_number),
                Err(Error::SignatureVerification(0))
            );
        }
    }

    /// The two forms of typed data: the Ethermint one is the amino JSON
    /// sign doc under typed members; the V2 one two JSON strings.
    #[test]
    fn typed_data_forms() {
        let tx = decode(&VECTORS[1]);
        let typed = tx.eip712_typed_data(0, "injective-1", 22735).unwrap();
        assert_eq!(typed.primary_type(), "Tx");
        assert_eq!(typed.domain()["verifyingContract"], "cosmos");
        assert_eq!(
            typed.encode_type("Tx").unwrap(),
            "Tx(string account_number,string chain_id,Fee fee,string memo,Msg[] msgs,string sequence,string timeout_height)Coin(string denom,string amount)Fee(Coin[] amount,string gas)Msg(string type,MsgValue value)MsgValue(string delegator_address,string validator_address)"
        );
        assert_eq!(typed.message()["account_number"], "22735");
        assert_eq!(typed.message()["sequence"], "201");

        let tx = decode(&VECTORS[2]);
        let typed = tx.eip712_typed_data(0, "injective-1", 1203).unwrap();
        assert_eq!(
            typed.encode_type("Tx").unwrap(),
            "Tx(string context,string msgs)"
        );
        assert_eq!(
            typed.message()["context"],
            "{\"account_number\":1203,\"chain_id\":\"injective-1\",\"fee\":{\"amount\":[{\"denom\":\"inj\",\"amount\":\"48392960000000\"}],\"gas\":302456},\"memo\":\"\",\"sequence\":297,\"timeout_height\":195721592}"
        );
        assert_eq!(
            typed.message()["msgs"],
            "[{\"@type\":\"/cosmos.staking.v1beta1.MsgDelegate\",\"delegator_address\":\"inj1dg624dx4lu0znl3j9xnmr6sg0llla3trw07uk9\",\"validator_address\":\"injvaloper13v0sulppc8pgtk4907p3vaqgq54vyl9yqmf7av\",\"amount\":{\"denom\":\"inj\",\"amount\":\"2957510618272884000\"}}]"
        );
        // without the extension there is no chain id
        let mut bare = tx.clone();
        bare.body.extension_options.clear();
        assert_eq!(
            bare.eip712_typed_data(0, "injective-1", 1203).err(),
            Some(Error::MissingChainId)
        );
    }

    /// A transaction built, signed in both forms and verified.
    #[test]
    fn build_sign_verify() {
        let key = SecpPrivateKey::from_bytes(&[5u8; 32]).unwrap();
        let me = Address::from_public_key("inj", KeyType::InjectiveSecp256k1, &key.public_key())
            .unwrap()
            .to_string();
        let send = MsgSend::new(
            &me,
            "inj1dg624dx4lu0znl3j9xnmr6sg0llla3trw07uk9",
            std::vec![Coin::new(1_000, "inj")],
        );
        let mut body = TxBody::new(std::vec![Msg::Send(send)]).with_timeout_height(10);
        body.extension_options
            .push(ExtensionOptionsWeb3Tx::new(1).to_any());
        for mode in [SIGN_MODE_LEGACY_AMINO_JSON, SIGN_MODE_EIP712_V2] {
            let mut tx = Tx::new(
                body.clone(),
                AuthInfo::new(
                    std::vec![
                        SignerInfo::new(KeyType::InjectiveSecp256k1, &key.public_key(), 3)
                            .with_mode(mode)
                    ],
                    Fee::new(std::vec![Coin::new(5_000, "inj")], 200_000),
                ),
            );
            tx.sign(&key, "injective-1", 7).unwrap();
            assert_eq!(tx.signatures[0].len(), 65);
            assert!(matches!(tx.signatures[0][64], 27 | 28));
            tx.verify(0, "injective-1", 7).unwrap();
            let back = Tx::decode(&tx.encode()).unwrap();
            back.verify(0, "injective-1", 7).unwrap();
            // a 64-byte signature is not what the chain takes here
            let mut short = tx.clone();
            short.signatures[0].truncate(64);
            assert_eq!(
                short.verify(0, "injective-1", 7),
                Err(Error::SignatureVerification(0))
            );
        }
    }
}

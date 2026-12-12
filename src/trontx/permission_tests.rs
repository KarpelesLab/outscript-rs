//! `AccountPermissionUpdateContract` against mainnet transactions.

use super::*;

fn a(s: &str) -> TronAddress {
    let mut out = [0u8; 21];
    hex::decode_to_slice(s, &mut out).unwrap();
    out
}

/// Mainnet transaction
/// `48964718119540afe94c4382c02719933d148cac3031e2bd0e9e43056235475e`
/// (block 88808624), as TronGrid returned it
/// (`https://api.trongrid.io/wallet/gettransactionbyid`, December 2026):
/// `raw_data_hex`, `txID`, `signature`, and the contract as the node
/// decoded it (`raw_data.contract[0].parameter.value`): the owner
/// permission goes to another account's key, the one active permission
/// stays with the account's own.
const TXID: &str = "48964718119540afe94c4382c02719933d148cac3031e2bd0e9e43056235475e";
const RAW: &str = "0a021ca922087a9dc55a8c4e7db2409eabaddca6345ad001082e12cb010a3c747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e4163636f756e745065726d697373696f6e557064617465436f6e7472616374128a010a1541d82973aa46fe8a3a4f324a91e0440cefa20f5eab12241a056f776e657220013a190a1541ed32768a793f304a9d3c171a134b7030cba484c71001224b080210021a06616374697665200132207fff1fc0033ec30f0000000000000000000000000000000000000000000000003a190a1541d82973aa46fe8a3a4f324a91e0440cefa20f5eab100170a0dfa8dca634";
const SIG: &str = "5ed22da68de67d1138613b863fe39f100bc04fe5eb616cc133d14d7a5fed87a2109755882c83dd1b7171a13d8c5fce085f6aaf4b852da8f5738ea8cdeb1a59fa00";
const OWNER: &str = "41d82973aa46fe8a3a4f324a91e0440cefa20f5eab";
const KEY: &str = "41ed32768a793f304a9d3c171a134b7030cba484c7";
const OPERATIONS: &str = "7fff1fc0033ec30f000000000000000000000000000000000000000000000000";

#[test]
fn mainnet_vector() {
    let raw = hex::decode(RAW).unwrap();
    let mut txid = [0u8; 32];
    hex::decode_to_slice(TXID, &mut txid).unwrap();
    let mut sig = [0u8; 65];
    hex::decode_to_slice(SIG, &mut sig).unwrap();
    let mut operations = [0u8; 32];
    hex::decode_to_slice(OPERATIONS, &mut operations).unwrap();

    let tx = TronTx::parse(&raw).unwrap();
    let TronContract::AccountPermissionUpdate(c) = tx.contract else {
        panic!("{:?}", tx.contract)
    };
    assert_eq!(c.owner, a(OWNER));
    let key = TronKey {
        address: a(KEY),
        weight: 1,
    };
    // the owner permission: type Owner and id 0 (omitted), "owner"
    let p = c.owner_permission;
    assert_eq!(p.permission_type, TronPermissionType::Owner);
    assert_eq!((p.id, p.name, p.threshold, p.parent_id), (0, "owner", 1, 0));
    assert!(p.operations.is_empty());
    assert_eq!(p.keys.iter().collect::<Vec<_>>(), [key]);
    assert_eq!(c.witness, None);
    // one active permission, with the account's own key
    assert_eq!(c.actives.len(), 1);
    let active = c.actives.iter().next().unwrap();
    assert_eq!(active.permission_type, TronPermissionType::Active);
    assert_eq!((active.id, active.name, active.threshold), (2, "active", 1));
    assert_eq!(active.operations, operations);
    let own = TronKey {
        address: a(OWNER),
        weight: 1,
    };
    assert_eq!(active.keys.iter().collect::<Vec<_>>(), [own]);
    // 7f ff 1f c0 03 3e ...: bit t % 8 of byte t / 8. Byte 0 (0x7f) has
    // TransferContract (1), byte 1 (0xff) WithdrawBalanceContract (13),
    // byte 3 (0xc0) TriggerSmartContract (31) but not 29, byte 5 (0x3e) 41
    // to 45 but not AccountPermissionUpdateContract (46)
    assert!(active.allows(TronTransfer::CONTRACT_TYPE));
    assert!(active.allows(TronWithdrawBalance::CONTRACT_TYPE));
    assert!(active.allows(TronTriggerSmartContract::CONTRACT_TYPE));
    assert!(!active.allows(29));
    assert!(active.allows(45));
    assert!(!active.allows(TronAccountPermissionUpdate::CONTRACT_TYPE));
    assert!(!active.allows(255 + 8));
    assert_eq!(active.weight_of(&[a(OWNER)]), 1);
    assert_eq!(active.weight_of(&[a(KEY)]), 0);

    // the id, and the bytes back
    assert_eq!(tx.txid(), Ok(txid));
    let mut out = [0u8; 512];
    let n = tx.raw_data_to_slice(&mut out).unwrap();
    assert_eq!(&out[..n], &raw[..]);
    // signed under the owner permission by the account's own key (the
    // owner permission before the update)
    assert_eq!(tx.permission_id, 0);
    assert_eq!(tx.signer(&sig), Ok(a(OWNER)));

    // the constructor builds the same contract
    let keys = [key];
    let own_keys = [own];
    let actives = [TronPermission::active(
        2,
        "active",
        1,
        &operations,
        &own_keys,
    )];
    let built = TronTx::account_permission_update(
        a(OWNER),
        TronPermission::owner(1, &keys),
        None,
        &actives,
    )
    .unwrap();
    assert_eq!(built.contract, tx.contract);
    let rebuilt = TronTx {
        contract: built.contract,
        ..tx
    };
    assert_eq!(rebuilt.txid(), Ok(txid));
}

#[test]
fn round_trip_and_rules() {
    let owner = a(OWNER);
    let keys = [
        TronKey {
            address: owner,
            weight: 2,
        },
        TronKey {
            address: a(KEY),
            weight: 1,
        },
    ];
    let ops = [0xff; 32];
    let witness = TronPermission::new(TronPermissionType::Witness, 1, "witness", 1, &keys[..1]);
    let actives = [
        TronPermission::active(2, "a", 2, &ops, &keys),
        TronPermission::active(3, "b", 1, &ops, &keys[1..]),
    ];
    let tx = TronTx {
        expiration: 1,
        ..TronTx::account_permission_update(
            owner,
            TronPermission::owner(3, &keys),
            Some(witness),
            &actives,
        )
        .unwrap()
    };
    let mut out = [0u8; 1024];
    let n = tx.raw_data_to_slice(&mut out).unwrap();
    let parsed = TronTx::parse(&out[..n]).unwrap();
    assert_eq!(parsed, tx);
    let TronContract::AccountPermissionUpdate(c) = parsed.contract else {
        unreachable!()
    };
    assert_eq!(
        c.witness.unwrap().permission_type,
        TronPermissionType::Witness
    );
    assert_eq!(c.actives.len(), 2);
    assert_eq!(c.owner_permission.weight_of(&[owner, a(KEY)]), 3);

    // out-of-range integers and bad addresses
    let big = [TronKey {
        address: owner,
        weight: u64::MAX,
    }];
    assert_eq!(
        TronTx::account_permission_update(owner, TronPermission::owner(1, &big), None, &actives),
        Err(Error::TooLarge)
    );
    let mut bad = keys;
    bad[1].address[0] = 0;
    assert_eq!(
        TronTx::account_permission_update(owner, TronPermission::owner(1, &bad), None, &actives),
        Err(Error::InvalidAddress)
    );
    let mut p = TronPermission::owner(1, &keys);
    p.id = u32::MAX;
    assert_eq!(
        TronTx::account_permission_update(owner, p, None, &actives),
        Err(Error::TooLarge)
    );
}

#[test]
fn parse_rejects() {
    let raw = hex::decode(RAW).unwrap();
    let tx = TronTx::parse(&raw).unwrap();
    let TronContract::AccountPermissionUpdate(c) = tx.contract else {
        unreachable!()
    };
    let mut param = [0u8; 256];
    let mut s = crate::sink::SliceSink::new(&mut param);
    permission::write_update(&mut s, &c);
    let n = s.finish().unwrap();
    let param = &param[..n];
    assert_eq!(permission::parse_update(param), Ok(c));
    // without an owner permission
    let mut only_owner = [0u8; 23];
    only_owner.copy_from_slice(&param[..23]);
    assert_eq!(
        permission::parse_update(&only_owner),
        Err(Error::InvalidData)
    );
    // an owner permission given twice
    let mut twice = param.to_vec();
    let owner_perm = &param[23..23 + 2 + usize::from(param[24])];
    twice.extend_from_slice(owner_perm);
    assert_eq!(permission::parse_update(&twice), Err(Error::InvalidData));
    // an unknown field
    let mut unknown = param.to_vec();
    unknown.extend_from_slice(&[0x28, 1]);
    assert_eq!(
        permission::parse_update(&unknown),
        Err(Error::UnsupportedField)
    );
    // a bad permission type
    let mut bad_type = param.to_vec();
    bad_type.extend_from_slice(&[0x22, 2, 0x08, 9]);
    assert_eq!(permission::parse_update(&bad_type), Err(Error::InvalidData));
}

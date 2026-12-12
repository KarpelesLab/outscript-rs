//! Resource and staking contracts against mainnet transactions.

use super::*;

/// A mainnet transaction as TronGrid returned it
/// (`https://api.trongrid.io/wallet/getblockbynum`, December 2026): its
/// `raw_data_hex`, `txID` and `signature`, and the contract as the node
/// decoded it (`raw_data.contract[0].parameter.value`).
struct Vector {
    txid: &'static str,
    block: u64,
    raw_data: &'static str,
    signature: &'static str,
    permission_id: u32,
    /// Who signed, when it is not the owner: the key of the active
    /// permission `permission_id` of the owner's account, as
    /// `wallet/getaccount` lists it.
    signer: Option<&'static str>,
    contract: TronContract<'static>,
}

fn a(s: &str) -> TronAddress {
    let mut out = [0u8; 21];
    hex::decode_to_slice(s, &mut out).unwrap();
    out
}

const fn vote(address: [u8; 21], count: u64) -> TronVote {
    TronVote { address, count }
}

/// The votes of the `VoteWitnessContract` vector.
const VOTES: &[TronVote] = &[
    vote(
        hex_literal(b"418a59893eec6c27b7fe9c50a823747a647cbd553b"),
        183,
    ),
    vote(
        hex_literal(b"41beab998551416b02f6721129bb01b51fceceba08"),
        183,
    ),
    vote(
        hex_literal(b"41c189fa6fc9ed7a3580c3fe291915d5c6a6259be7"),
        183,
    ),
];

const fn hex_literal(s: &[u8; 42]) -> [u8; 21] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            _ => c - b'a' + 10,
        }
    }
    let mut out = [0u8; 21];
    let mut i = 0;
    while i < 21 {
        out[i] = nibble(s[2 * i]) << 4 | nibble(s[2 * i + 1]);
        i += 1;
    }
    out
}

fn vectors() -> [Vector; 12] {
    [
        Vector {
            txid: "4c01615f8746bee17e9fbcbb87e8e74dd42f67015295953ae41a49be51b23176",
            block: 88805935,
            raw_data: "0a0212202208063945f3794b8eea40f7b296daa6345a59083612550a34747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e467265657a6542616c616e63655632436f6e7472616374121d0a1541f058039cd5a1cca75be3e4f435016adb358baf5b1080c5b0ca1770f7d5bad8a634",
            signature: "eb6586fbaf86bdffbcc765ee825e72738bca6fc7acc4c5e84c6f0a07476b2c1d62080d3bd9dffa9decd8a9376133c89845d484570ce0e19be144c4eae3f993691b",
            permission_id: 0,
            signer: None,
            contract: TronContract::FreezeBalanceV2(TronFreezeBalanceV2 {
                owner: a("41f058039cd5a1cca75be3e4f435016adb358baf5b"),
                frozen_balance: 6_330_000_000,
                resource: TronResource::Bandwidth,
            }),
        },
        Vector {
            txid: "3c64e526973c04b76ff1ecbb51ea712b4f8bef10daa5624cca257f4a0ee64b32",
            block: 88806972,
            raw_data: "0a02163b22082ca5027145813d624080d3fed9a6345a5c083612560a34747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e467265657a6542616c616e63655632436f6e7472616374121e0a154165d9b403d7107957268d8d793d87897eb70a4aef10e9f797491801280370a0fefad9a634",
            signature: "d5ca35b260069628ace61a6ef098c87efe5cd27355a577fd09dde879b7c68ba4773e68c90ce791c3eb3ee8bd39aa5b0812015d496b30225485b64217cf1c6a161c",
            permission_id: 3,
            signer: Some("410b0a4f04418e7ed9eedc76849c2f682c5654d3ea"),
            contract: TronContract::FreezeBalanceV2(TronFreezeBalanceV2 {
                owner: a("4165d9b403d7107957268d8d793d87897eb70a4aef"),
                frozen_balance: 153_484_265,
                resource: TronResource::Energy,
            }),
        },
        Vector {
            txid: "346c4e763a0eff5a0f51fb4b7c14764dab7db4f53cd6926b1a97e836d1d06ffc",
            block: 88805960,
            raw_data: "0a021246220852e7767d7c8264244088e2d6e9a6345a5c083712580a36747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e556e667265657a6542616c616e63655632436f6e7472616374121e0a1541ab423b5fa3ebe9fd4b4bc552e735a47047aaec3910c0fcf03518017088c0c1d8a634",
            signature: "543a9dced840f8dc88fc7679ac3d43cd1b270de0dd7e384fff9916d03582e729770a156c9ec0d414beebabe291fe3f1a1cb71ef87e9109f1d54943bc3c0dce0b00",
            permission_id: 0,
            signer: None,
            contract: TronContract::UnfreezeBalanceV2(TronUnfreezeBalanceV2 {
                owner: a("41ab423b5fa3ebe9fd4b4bc552e735a47047aaec39"),
                unfreeze_balance: 113_000_000,
                resource: TronResource::Energy,
            }),
        },
        Vector {
            txid: "e3baa5dd3dd044cb341a9242b0806ea573fdc3534a2896378a7f460f0317d2e1",
            block: 88806976,
            raw_data: "0a02162a2208c91765ddbd6a1a8640b8eafed9a6345a5a083812560a3b747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e5769746864726177457870697265556e667265657a65436f6e747261637412170a1541eb311d8421801a3f68515c6b87c5db22a39a7c4170a9a2fbd9a634",
            signature: "9be155d05e3da5661dbabc57430bc692735b869cd220c107f696954a365ee669754a6f0d63f4758e4aafba9c545f85caa22da631e3249fdd2f9ebf6941e7fe2501",
            permission_id: 0,
            signer: None,
            contract: TronContract::WithdrawExpireUnfreeze(TronWithdrawExpireUnfreeze {
                owner: a("41eb311d8421801a3f68515c6b87c5db22a39a7c41"),
            }),
        },
        Vector {
            txid: "4b6a7ece77c615baba7759f19d3fcdec1d36636e5e90f892d53b38deafb0d829",
            block: 88807500,
            raw_data: "0a021838220869c2c0197ce7bbe140c892dfdaa6345a7a083912740a35747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e44656c65676174655265736f75726365436f6e7472616374123b0a1541bd5d951957d8203e40ee388426b882da2237e7f61001188080eae518221541f3f93e2dad04eb1b20fe67367167faa8d6229eed280130c8012803708ecedbdaa634",
            signature: "305df799498af960ca215a27cfde580d4690996bfd1e56e235a3ba9e2ee229d72ce0678a3bbe75c1437ba777daadf1ea24696db2ce15cbd4c191a85fe5dc891701",
            permission_id: 3,
            signer: Some("41464bfd8b4748bd27bd94e75ff94fbf89618780c1"),
            contract: TronContract::DelegateResource(TronDelegateResource {
                owner: a("41bd5d951957d8203e40ee388426b882da2237e7f6"),
                resource: TronResource::Energy,
                balance: 6_656_000_000,
                receiver: a("41f3f93e2dad04eb1b20fe67367167faa8d6229eed"),
                lock: true,
                lock_period: 200,
            }),
        },
        Vector {
            txid: "c49c449a8771271f5cb104333442cbc11b9223d90d17c7d01e24ec7a66d089d7",
            block: 88807500,
            raw_data: "0a021838220869c2c0197ce7bbe140c892dfdaa6345a750839126f0a35747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e44656c65676174655265736f75726365436f6e747261637412360a1541a4105386a7c43bf8d5933154ce62241654f4855b1001188086d69d32221541596e104e2c9953685d7fdeb20af7153cb163a28c280370bbcedbdaa634",
            signature: "7534f7c8f9c5391a3b051546bdd7e6ce4a50212858abeb83e380b4e94690221ca5ec16a07e62a8414e7feb32c188aeb3316437d809ddb4de8a3c41391a06396100",
            permission_id: 3,
            signer: Some("41477e793c930bc191b512e0920e1f422080071a96"),
            contract: TronContract::DelegateResource(TronDelegateResource {
                owner: a("41a4105386a7c43bf8d5933154ce62241654f4855b"),
                resource: TronResource::Energy,
                balance: 13_484_000_000,
                receiver: a("41596e104e2c9953685d7fdeb20af7153cb163a28c"),
                lock: false,
                lock_period: 0,
            }),
        },
        Vector {
            txid: "353244bc1431088af75abd18ec2215874ec61b965caaaa01d17f869919a520a5",
            block: 88807500,
            raw_data: "0a021838220869c2c0197ce7bbe140dfe2f0eba6345a75083a12710a37747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e556e44656c65676174655265736f75726365436f6e747261637412360a1541208227e02dfe6742caa77d0e42eb96141e8c9913100118c0f4bbb31e2215411d973af03eb3c993bb60fa26862f0d4ea221b99570dfc0dbdaa634",
            signature: "6ee585f7111c6d672f67846df7dfdb36224f7e86ca1e20d8ff6b5062125f4a496264c703b63b56015e8ff12b95968857b0f40d3f1dbdb2486213f75a9367bbb701",
            permission_id: 0,
            signer: None,
            contract: TronContract::UnDelegateResource(TronUnDelegateResource {
                owner: a("41208227e02dfe6742caa77d0e42eb96141e8c9913"),
                resource: TronResource::Energy,
                balance: 8_161_000_000,
                receiver: a("411d973af03eb3c993bb60fa26862f0d4ea221b995"),
            }),
        },
        Vector {
            txid: "71cc9e12b1d89c061144326d67ab4da826c9650b91e896e9b42c3456907307b1",
            block: 88807500,
            raw_data: "0a021838220869c2c0197ce7bbe140a88d80dba6345a74083a126e0a37747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e556e44656c65676174655265736f75726365436f6e747261637412330a154135ee314ae45edffb971e300179ab5e6523fe3a241888a8c5752215417278699f1439e0b8619d2f07dd74127b072b9e8b280370b9d1dbdaa634",
            signature: "be8b83c05db830b84f587c530b923c546ceca0f9c430727867d44159bba439693c0275e0d0bd36c1bd4f7a0e0dfcf2f9cd1b5b0efdaa1247a82cb282c0ecea1401",
            permission_id: 3,
            signer: Some("41b94008baf0eaa53bc29d35c1e3890a02a5bceb2a"),
            contract: TronContract::UnDelegateResource(TronUnDelegateResource {
                owner: a("4135ee314ae45edffb971e300179ab5e6523fe3a24"),
                resource: TronResource::Bandwidth,
                balance: 246_502_408,
                receiver: a("417278699f1439e0b8619d2f07dd74127b072b9e8b"),
            }),
        },
        Vector {
            txid: "40e70e456b77c3c7132634017d99f7702641d1b053fb05cb8dff98b73daa6e69",
            block: 88807465,
            raw_data: "0a021824220890f8023feef7f04b40f897d8daa6345aa4010804129f010a30747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e566f74655769746e657373436f6e7472616374126b0a1541178136cc39c3c3cf612cc485ec9a56345e4ec1b7121a0a15418a59893eec6c27b7fe9c50a823747a647cbd553b10b701121a0a1541beab998551416b02f6721129bb01b51fceceba0810b701121a0a1541c189fa6fc9ed7a3580c3fe291915d5c6a6259be710b7017098c3d4daa634",
            signature: "5fb8d3e326cf684c8e59021999ab1d61a56c21ab1f0f9f5492fd9f847a138f86792bd46ba2c1b6721b95fb2d4e9de41a48aad22d4c036fd8fc9283d6a108b93a00",
            permission_id: 0,
            signer: None,
            contract: TronContract::VoteWitness(TronVoteWitness {
                owner: a("41178136cc39c3c3cf612cc485ec9a56345e4ec1b7"),
                votes: TronVotes::new(VOTES),
            }),
        },
        Vector {
            txid: "ffcc9c564611ccbaf2381bfc6e2346d7d0566dac772d69294b2531e057466bef",
            block: 88806994,
            raw_data: "0a02163d22081f316d265c5916f640e0a782daa6345a53080d124f0a34747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e576974686472617742616c616e6365436f6e747261637412170a15411573e8b753f5ddad8311285821798ef4a26fe5c37098e1fed9a634",
            signature: "91812d71fd466e5b55690b2f6326ba0d98bdd92b55b8f531e9d2b269f37ad5d962ab3875471be2c9a8945b1ac87ef760606b85bee8bbbd9803cdfcfb85aca01b00",
            permission_id: 0,
            signer: None,
            contract: TronContract::WithdrawBalance(TronWithdrawBalance {
                owner: a("411573e8b753f5ddad8311285821798ef4a26fe5c3"),
            }),
        },
        // `CancelAllUnfreezeV2Contract`, from a `getblockbylimitnext` scan
        // of TronGrid (December 2026) and `wallet/gettransactionbyid`
        Vector {
            txid: "fd73a1d031cb0ae448a1e5be1eb8d0f43235771e9c92cab37c097e6d498d8bb9",
            block: 88807458,
            raw_data: "0a02181d22082c3e7c32f8282e2a40f0f3d6daa6345a57083b12530a38747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e43616e63656c416c6c556e667265657a655632436f6e747261637412170a1541178136cc39c3c3cf612cc485ec9a56345e4ec1b770909fd3daa634",
            signature: "7ab8ec67480f794824e79b35092c2895b641f3e3080276af0acc13ff6431e0804cea549617218aa53f9985352d946c95d0413c7ef547ee2ff230979db2f4625300",
            permission_id: 0,
            signer: None,
            contract: TronContract::CancelAllUnfreezeV2(TronCancelAllUnfreezeV2 {
                owner: a("41178136cc39c3c3cf612cc485ec9a56345e4ec1b7"),
            }),
        },
        Vector {
            txid: "819b6590340dd3ba4c18065bb65fbd9bc8b710248ef78f06d2b06cbc48893ddc",
            block: 88805685,
            raw_data: "0a021132220817b7da552092766b4088d092d8a6345a57083b12530a38747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e43616e63656c416c6c556e667265657a655632436f6e747261637412170a1541905fd3bc9227f08e868a773ab82649773206550c70a8fb8ed8a634",
            signature: "f33a653787d1c406791926b185998781c40bb81afcd10203708ea17b49d3722b599a12cd331ea700261c0889edbf452a03403d8a5d671b8dc0badf9e5f6aec5d01",
            permission_id: 0,
            signer: None,
            contract: TronContract::CancelAllUnfreezeV2(TronCancelAllUnfreezeV2 {
                owner: a("41905fd3bc9227f08e868a773ab82649773206550c"),
            }),
        },
    ]
}

#[test]
fn mainnet_vectors() {
    for v in vectors() {
        let raw = hex::decode(v.raw_data).unwrap();
        let mut txid = [0u8; 32];
        hex::decode_to_slice(v.txid, &mut txid).unwrap();
        let mut sig = [0u8; 65];
        hex::decode_to_slice(v.signature, &mut sig).unwrap();

        let tx = TronTx::parse(&raw).unwrap();
        assert_eq!(tx.contract, v.contract, "{}", v.txid);
        assert_eq!(tx.permission_id, v.permission_id, "{}", v.txid);
        assert!(v.block > 88_000_000);

        // the id is the SHA-256 of the raw data, which is reproduced byte
        // for byte
        assert_eq!(sha256_once(&raw), txid);
        assert_eq!(tx.txid(), Ok(txid));
        let mut out = [0u8; 512];
        let n = tx.raw_data_to_slice(&mut out).unwrap();
        assert_eq!(&out[..n], &raw[..]);
        assert_eq!(tx.raw_data_len(), raw.len());

        // the signer: the owner, or the key of the active permission used
        let signer = v.signer.map_or(tx.contract.owner().unwrap(), a);
        assert_eq!(tx.signer(&sig), Ok(signer), "{}", v.txid);
        assert_eq!(v.signer.is_some(), v.permission_id != 0);

        // the same contract built anew from its fields
        let rebuilt = TronTx {
            contract: match v.contract {
                TronContract::VoteWitness(c) => {
                    let votes: [TronVote; 3] =
                        core::array::from_fn(|i| c.votes.iter().nth(i).unwrap());
                    assert_eq!(c.votes.len(), 3);
                    assert_eq!(
                        TronTx::vote_witness(c.owner, &votes).unwrap().contract,
                        tx.contract
                    );
                    v.contract
                }
                c => c,
            },
            ..tx
        };
        assert_eq!(rebuilt.txid(), Ok(txid));
    }
}

/// The constructors build the contracts of the mainnet vectors.
#[test]
fn constructors_match_vectors() {
    let v = vectors();
    let same = |tx: TronTx<'_>, v: &Vector| assert_eq!(tx.contract, v.contract, "{}", v.txid);
    same(
        TronTx::freeze_balance_v2(
            a("41f058039cd5a1cca75be3e4f435016adb358baf5b"),
            6_330_000_000,
            TronResource::Bandwidth,
        )
        .unwrap(),
        &v[0],
    );
    same(
        TronTx::unfreeze_balance_v2(
            a("41ab423b5fa3ebe9fd4b4bc552e735a47047aaec39"),
            113_000_000,
            TronResource::Energy,
        )
        .unwrap(),
        &v[2],
    );
    same(
        TronTx::withdraw_expire_unfreeze(a("41eb311d8421801a3f68515c6b87c5db22a39a7c41")).unwrap(),
        &v[3],
    );
    same(
        TronTx::delegate_resource(
            a("41bd5d951957d8203e40ee388426b882da2237e7f6"),
            a("41f3f93e2dad04eb1b20fe67367167faa8d6229eed"),
            TronResource::Energy,
            6_656_000_000,
            Some(200),
        )
        .unwrap(),
        &v[4],
    );
    same(
        TronTx::delegate_resource(
            a("41a4105386a7c43bf8d5933154ce62241654f4855b"),
            a("41596e104e2c9953685d7fdeb20af7153cb163a28c"),
            TronResource::Energy,
            13_484_000_000,
            None,
        )
        .unwrap(),
        &v[5],
    );
    same(
        TronTx::undelegate_resource(
            a("41208227e02dfe6742caa77d0e42eb96141e8c9913"),
            a("411d973af03eb3c993bb60fa26862f0d4ea221b995"),
            TronResource::Energy,
            8_161_000_000,
        )
        .unwrap(),
        &v[6],
    );
    same(
        TronTx::vote_witness(a("41178136cc39c3c3cf612cc485ec9a56345e4ec1b7"), VOTES).unwrap(),
        &v[8],
    );
    same(
        TronTx::withdraw_balance(a("411573e8b753f5ddad8311285821798ef4a26fe5c3")).unwrap(),
        &v[9],
    );
    same(
        TronTx::cancel_all_unfreeze_v2(a("41178136cc39c3c3cf612cc485ec9a56345e4ec1b7")).unwrap(),
        &v[10],
    );
    same(
        TronTx::cancel_all_unfreeze_v2(a("41905fd3bc9227f08e868a773ab82649773206550c")).unwrap(),
        &v[11],
    );

    // the checks
    let me = a("41f058039cd5a1cca75be3e4f435016adb358baf5b");
    let mut foreign = me;
    foreign[0] = 0xa0;
    let too_big = i64::MAX as u64 + 1;
    assert_eq!(
        TronTx::freeze_balance_v2(me, too_big, TronResource::Energy),
        Err(Error::TooLarge)
    );
    assert_eq!(
        TronTx::unfreeze_balance_v2(foreign, 1, TronResource::Energy),
        Err(Error::InvalidAddress)
    );
    assert_eq!(
        TronTx::delegate_resource(me, foreign, TronResource::Energy, 1, None),
        Err(Error::InvalidAddress)
    );
    assert_eq!(
        TronTx::delegate_resource(me, me, TronResource::Energy, 1, Some(too_big)),
        Err(Error::TooLarge)
    );
    assert_eq!(
        TronTx::undelegate_resource(me, me, TronResource::Energy, too_big),
        Err(Error::TooLarge)
    );
    assert_eq!(
        TronTx::cancel_all_unfreeze_v2(foreign),
        Err(Error::InvalidAddress)
    );
    assert_eq!(
        TronTx::withdraw_balance(foreign),
        Err(Error::InvalidAddress)
    );
    assert_eq!(
        TronTx::withdraw_expire_unfreeze(foreign),
        Err(Error::InvalidAddress)
    );
    assert_eq!(
        TronTx::vote_witness(me, &[vote(foreign, 1)]),
        Err(Error::InvalidAddress)
    );
    assert_eq!(
        TronTx::vote_witness(me, &[vote(me, too_big)]),
        Err(Error::TooLarge)
    );
}

/// `CancelAllUnfreezeV2Contract` is the owner alone, as in the other
/// owner-only contracts (compare the `WithdrawExpireUnfreezeContract`
/// vector; the mainnet vectors above check it directly).
#[test]
fn cancel_all_unfreeze_round_trip() {
    let v = &vectors()[3];
    let TronContract::WithdrawExpireUnfreeze(c) = v.contract else {
        unreachable!()
    };
    let raw = hex::decode(v.raw_data).unwrap();
    let tx = TronTx::parse(&raw).unwrap();
    let cancel = TronTx {
        contract: TronTx::cancel_all_unfreeze_v2(c.owner).unwrap().contract,
        ..tx
    };
    let mut out = [0u8; 256];
    let n = cancel.raw_data_to_slice(&mut out).unwrap();
    // the same parameter, under another type and type URL
    let url = TronCancelAllUnfreezeV2::TYPE_URL.as_bytes();
    assert!(out[..n].windows(url.len()).any(|w| w == url));
    assert!(out[..n].windows(2).any(|w| w == [0x08, 59]));
    let parameter_at = |raw: &[u8]| {
        raw.windows(23)
            .position(|w| w[..2] == [0x0a, 0x15] && w[2..] == c.owner)
    };
    assert!(parameter_at(&out[..n]).is_some() && parameter_at(&raw).is_some());
    assert_eq!(TronTx::parse(&out[..n]), Ok(cancel));
    assert_eq!(cancel.contract.owner(), Some(c.owner));
}

/// What does not reproduce the bytes, or is not what the contract says, is
/// rejected.
#[test]
fn parse_rejects_stake() {
    let owner = a("41f058039cd5a1cca75be3e4f435016adb358baf5b");
    let parse_as = |contract_type, type_url, parameter: &[u8]| {
        let tx = TronTx {
            expiration: 1,
            ..TronTx::new(TronContract::Other(TronOtherContract {
                contract_type,
                type_url,
                parameter,
            }))
        }
        .with_ref_block(1, &[1; 32]);
        let mut raw = [0u8; 512];
        let n = tx.raw_data_to_slice(&mut raw).unwrap();
        TronTx::parse(&raw[..n]).map(|tx| tx.contract.contract_type())
    };
    let mut p = vec![0x0a, 0x15];
    p.extend_from_slice(&owner);
    let freeze = |extra: &[u8]| {
        let mut p = p.clone();
        p.extend_from_slice(extra);
        parse_as(54, TronFreezeBalanceV2::TYPE_URL, &p)
    };
    assert_eq!(freeze(&[0x10, 0x01, 0x18, 0x01]), Ok(54));
    // an unknown resource
    assert_eq!(freeze(&[0x10, 0x01, 0x18, 0x03]), Err(Error::InvalidData));
    // an explicit default resource is not what java-tron writes
    assert_eq!(freeze(&[0x10, 0x01, 0x18, 0x00]), Err(Error::NonCanonical));
    // a field the contract does not have
    assert_eq!(freeze(&[0x20, 0x01]), Err(Error::UnsupportedField));
    // the receiver is required
    assert_eq!(
        parse_as(57, TronDelegateResource::TYPE_URL, &p),
        Err(Error::InvalidData)
    );
    // a lock that is not a bool
    let mut d = p.clone();
    d.extend_from_slice(&[0x22, 0x15]);
    d.extend_from_slice(&owner);
    assert_eq!(parse_as(57, TronDelegateResource::TYPE_URL, &d), Ok(57));
    d.extend_from_slice(&[0x28, 0x02]);
    assert_eq!(
        parse_as(57, TronDelegateResource::TYPE_URL, &d),
        Err(Error::InvalidData)
    );
    // the owner is required
    assert_eq!(
        parse_as(13, TronWithdrawBalance::TYPE_URL, &[]),
        Err(Error::InvalidData)
    );
    // votes: `support` is not modelled, a vote needs its address
    let mut votes = p.clone();
    votes.extend_from_slice(&[0x12, 0x02, 0x10, 0x01]);
    assert_eq!(
        parse_as(4, TronVoteWitness::TYPE_URL, &votes),
        Err(Error::InvalidData)
    );
    let mut support = p.clone();
    support.extend_from_slice(&[0x18, 0x01]);
    assert_eq!(
        parse_as(4, TronVoteWitness::TYPE_URL, &support),
        Err(Error::UnsupportedField)
    );
    // no votes at all is a vote
    assert_eq!(parse_as(4, TronVoteWitness::TYPE_URL, &p), Ok(4));
}

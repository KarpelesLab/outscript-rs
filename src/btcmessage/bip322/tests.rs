//! BIP-322 tests. Vectors: the BIP's `basic-test-vectors.json` and
//! `generated-test-vectors.json` (bitcoin/bips `bip-0322/`, BIP 2.1.0, made by
//! btcd PR 2521), and the taproot signing vector of rust-bitcoin/bip322
//! (`src/tests/signing.rs`).

use super::*;

/// A valid signature vector.
struct Vector {
    kind: &'static str,
    address: &'static str,
    message: &'static str,
    keys: &'static [&'static str],
    witness_script: &'static str,
    redeem_script: &'static str,
    version: u32,
    locktime: u32,
    sequence: u32,
    signature: &'static str,
}

/// `bip-0322/basic-test-vectors.json` and `generated-test-vectors.json`
/// (bitcoin/bips, BIP-322 2.1.0): (type, address, message, WIF keys,
/// witness script, redeem script, version, lock time, sequence, signature).
const VALID: &[Vector] = &[
    Vector {
        kind: "p2wpkh",
        address: "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        message: "",
        keys: &["L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k"],
        witness_script: "",
        redeem_script: "",
        version: 0,
        locktime: 0,
        sequence: 0,
        signature: "smpAkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=",
    },
    Vector {
        kind: "p2wpkh",
        address: "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        message: "",
        keys: &["L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k"],
        witness_script: "",
        redeem_script: "",
        version: 0,
        locktime: 0,
        sequence: 0,
        signature: "smpAkgwRQIhAPkJ1Q4oYS0htvyuSFHLxRQpFAY56b70UvE7Dxazen0ZAiAtZfFz1S6T6I23MWI2lK/pcNTWncuyL8UL+oMdydVgzAEhAsfxIAMZZEKUPYWI4BruhAQjzFT8FSFSajuFwrDL1Yhy",
    },
    Vector {
        kind: "p2wpkh",
        address: "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        message: "Hello World",
        keys: &["L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k"],
        witness_script: "",
        redeem_script: "",
        version: 0,
        locktime: 0,
        sequence: 0,
        signature: "smpAkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=",
    },
    Vector {
        kind: "p2wpkh",
        address: "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        message: "Hello World",
        keys: &["L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k"],
        witness_script: "",
        redeem_script: "",
        version: 0,
        locktime: 0,
        sequence: 0,
        signature: "smpAkgwRQIhAOzyynlqt93lOKJr+wmmxIens//zPzl9tqIOua93wO6MAiBi5n5EyAcPScOjf1lAqIUIQtr3zKNeavYabHyR8eGhowEhAsfxIAMZZEKUPYWI4BruhAQjzFT8FSFSajuFwrDL1Yhy",
    },
    Vector {
        kind: "p2wsh-multisig-3of3",
        address: "bc1qp0ahvfh83088w49k405szqgg4f3pptr7p2g06tdxfjcd40z4lh4q95lsz9",
        message: "This will be a p2wsh 3-of-3 multisig BIP 322 signed message",
        keys: &[
            "L4DksdGZ4KQJfcLHD5Dv25fu8Rxyv7hHi2RjZR4TYzr8c6h9VNrp",
            "KzSRqnCVwjzY8id2X5oHEJWXkSHwKUYaAXusjwgkES8BuQPJnPNu",
            "L1zt9Rw7HrU7jaguMbVzhiX8ffuVkmMis5wLHddXYuHWYf8u8uRj",
        ],
        witness_script: "5321027568b11f122ff8a7bc1c57e5c7642055bc618967b2f7bfe8e11fe99903c94dd321020a8bdf79cfa421d9655e9282800f115ff1d9db1e721ceb4248a3fcfec7faa67c21030c529e0ea40a00975d202624e39915daf7bdd2b71f31aa08596838781ce5f33a53ae",
        redeem_script: "",
        version: 0,
        locktime: 0,
        sequence: 0,
        signature: "smpBQBHMEQCIFX9aaqPJWq2Ff2kpen5bFDTid+ehgUOpHV0LfjncXy4AiA3GNicF7aKPzdpa9PCpmaYQs3pHd+qbvvhXdxOCKCAMAFIMEUCIQD/ELXg6CNYyUQijCg96JtgvgjZb9dsl1Ctof4QAeyTcQIgVM/1AAblFl/DCt6A1gJg+T/i2qU5SQD09+chFJzolRwBSDBFAiEAlqRfSFyWNVQhvaCnmeV5tyneiCWMTcFbuujoD/pFa3wCIGnZjfQb8NolSYq9asV+ZeBSkCGHJcqnaV4JYS5MYPEGAWlTIQJ1aLEfEi/4p7wcV+XHZCBVvGGJZ7L3v+jhH+mZA8lN0yECCovfec+kIdllXpKCgA8RX/HZ2x5yHOtCSKP8/sf6pnwhAwxSng6kCgCXXSAmJOOZFdr3vdK3HzGqCFloOHgc5fM6U64=",
    },
    Vector {
        kind: "p2tr",
        address: "bc1pss0zhytly75awhm6x2hhvd5lnzv3vssgrf9axfheq8ldyzn88ges79fler",
        message: "No prefix fallback",
        keys: &["KyrSGCFPhqZMjCe5fNTYddiLMp4tMj4gLKuJ26TsB2rvr1VJGPbt"],
        witness_script: "",
        redeem_script: "",
        version: 0,
        locktime: 0,
        sequence: 0,
        signature: "AUCJYOwOjxYAvatTAGYaVlNXBVyFuc4MwNQkOuK2tl8xhfKDONd0NjfYyNSYcRqeCp8hsAnCEPHAVEkO9h6vbQ/R",
    },
    Vector {
        kind: "p2wpkh",
        address: "bc1qqthe0hz8klx90e7stf6shclhsvqd5ly96pn53v",
        message: "2V6TUTMSH4VQ3Z7WZWKYD7DFNH",
        keys: &["KySmn2yeCukjHXnSu3M6vX7tNok4weu1FKbNEuVvm2b3ZidKhB4L"],
        witness_script: "",
        redeem_script: "",
        version: 0,
        locktime: 0,
        sequence: 0,
        signature: "smpAkgwRQIhALC6hdfxNy1n45d7UXSskRBdfZW0Al259E1kDMpipdYkAiAJPfZqb+WurZuf1apU5xeE6Igui9dvt5tihQLDvxlY1AEhAqbnruyo677ktQjio7XOchO3w51Dh9AbRVngha5jtNfT",
    },
    Vector {
        kind: "p2tr",
        address: "bc1pcquvhrqv0q68t4m0hfq6tpn006qrskyc7yrqnp2uyrf2emg3wynsdjyk38",
        message: "PURVOQ544B6HUATVBJZN5EZJUU",
        keys: &["L5XqN6ckPPsDiTbRxcsthwiWpDBfWLo4uquUEydsPt8rSMoTpqpc"],
        witness_script: "",
        redeem_script: "",
        version: 0,
        locktime: 0,
        sequence: 0,
        signature: "smpAUB6B2Rbupzua8LTQIF06516wzl+cwKy1be8RgoiW0riyXdKwe6GTz/5Hnb37m67pJwIKCh+D5jDueG6KpvYpmu8",
    },
    Vector {
        kind: "p2wsh-multisig-2of2",
        address: "bc1qw6g0rgrpuxvj4edkwtvzpmt3c5m08mhp8nuk3mrk4erufvlczp5ssdscjd",
        message: "G7ZTXXOVJFHGDD6XYJAGBAMT5A",
        keys: &[
            "L1jKMveHa8DnPfPVcVsz5r5FHe3D6KdPyBiQSND14uGyMMc8mAcK",
            "L3P5FL8vCZLyDYrHekomd76KTFb7dnXiiLHc1dhs4CfKKTa5BSRd",
        ],
        witness_script: "5221036cbbf3b066eac7bc9328889a120269821cba2a21ce566e587eade93eeeb84048210281856452ca5e031c117cceafe0644184dfe01b14dfa4fa99b8e9412186714c9652ae",
        redeem_script: "",
        version: 0,
        locktime: 0,
        sequence: 0,
        signature: "smpBABIMEUCIQCKl1f9Cj26k0fFWE48+O4ibhYJYPytbDZWJRaaG9BybwIgCbk+3BViWkpuu2RI+41dwtlQ/m/01G860pTFCzDFfokBSDBFAiEA0O77DJsaM7IO+Ht06sp3umzXB64CNNOwf2isZuPfdmwCIGlggOwRSkXsqlPhE1gMdd5hf7ycL33Orfrr4v/XnMGSAUdSIQNsu/OwZurHvJMoiJoSAmmCHLoqIc5Wblh+rek+7rhASCECgYVkUspeAxwRfM6v4GRBhN/gGxTfpPqZuOlBIYZxTJZSrg==",
    },
    Vector {
        kind: "p2wsh-multisig-3of3",
        address: "bc1qazhmhwl9sxgjmwnd96hh926s3x5l0cf64yy6hvyn6qms438x550qy5sgva",
        message: "Z3SB7SRL555ZGOHVMYT5WG7RIZ",
        keys: &[
            "L3QqMaMh8XnkLFGe8gAL4J1ko1froHUzFAJBxy4u5QPNf8Cp36if",
            "L1j2AddkFs9aKz6tCPd99CaYHUVmqVZHt1HHESWajvFsQeTobyJi",
            "KwEoVwAeuWQBiRhp76wD6siaxkj3rCrjHeG2xRMLtngbZbq8w88a",
        ],
        witness_script: "532102a8d34dd98e3f4983f913eec380edc4dd20a9b3b2b218040b8f77d863f0566e1c2102e8175a94cb706e3731daf26355e96fec1266974ad8ed0e737be3d67a7ead6f9b21032b697ab95806cebdb5b9fceadde920da97cb4373b6d2992a2e98f17f944905da53ae",
        redeem_script: "",
        version: 0,
        locktime: 0,
        sequence: 0,
        signature: "smpBQBHMEQCICNI6H6b+VCZV9Z2H6EW5hPrE1buC6SJuy2ljSNmQlGfAiASbm5UrA8KH6TwF6evx7COV+i27ubiq2v9TyLYPOO63gFIMEUCIQCMOFnJbg0sy88G6wUXjv5stjVgfvAokOogWsisdkAnlAIgETfBw7kJhISFu9vIomFcEF/1NsN6c0h3KjNcpmNAZtMBSDBFAiEA/lUU+wBeA3prt8vHRpcQN763OYZ8L61DfN0QI/gkHpMCIB2qHwgoXNTH0sdqeAMD2ah7dSTie2bflax3Q3I/GibQAWlTIQKo003Zjj9Jg/kT7sOA7cTdIKmzsrIYBAuPd9hj8FZuHCEC6BdalMtwbjcx2vJjVelv7BJml0rY7Q5ze+PWen6tb5shAytperlYBs69tbn86t3pINqXy0NzttKZKi6Y8X+USQXaU64=",
    },
    Vector {
        kind: "p2pkh",
        address: "13vU5PUSuArDXJdCWZvUFEbgJ2wcmtSJWn",
        message: "MOISC5NCQ42ADH2SUXLELUJOWH",
        keys: &["L2yn1ozY4azVxNzF2TLzGhmWQXnR2hoCZG5hCppQ4oxLtnq2CpM7"],
        witness_script: "",
        redeem_script: "",
        version: 2,
        locktime: 2016,
        sequence: 2016,
        signature: "fulAgAAAAGn3Z6t/gsHNyHdgZTOVro0Hej+qbd/ilU1ACalKoHX3gAAAABqRzBEAiB+8t/tm8Jm6zYv9JGZZVlAUjmqg7ZglIA39U+bim8EKQIgDv3E5cHOagN+xYgN3ZQjTYlAJp/WyslwJWuFP1TmM3IBIQJcPK2h9SY+Ki1oussvHnMdFAhJgsYBFPl+rNcMv9P1ROAHAAABAAAAAAAAAAABauAHAAA=",
    },
    Vector {
        kind: "p2wpkh",
        address: "bc1qrqtlzcq86850yzgsyq9sssawx2qxlx5yq3xpkd",
        message: "KLE5MMJBTNF4AVZXIO3GIL5UWF",
        keys: &["L35XkdYZZ9u9hj6hqDzc3iuRGGXx1GhmaMMr6sVAMMrd4AKBkhUp"],
        witness_script: "",
        redeem_script: "",
        version: 2,
        locktime: 2016,
        sequence: 2016,
        signature: "fulAgAAAAABAUrfzHHOLAKmgCIFSTT3krp+cQxj1BDPBN4GBg3tRmFXAAAAAADgBwAAAQAAAAAAAAAAAWoCSDBFAiEAjYj85zyhQKa9DbMO0reDwdhkNwKJkF3q2qFcijXDgMUCIAaQ75s3fwqrCeYIUJugLvhxZFxQIVquGN90vIKCW3QLASEDMurnDzvc0zABUwVwCADfGXoDx/M3SQnYt7e3IHDoU3PgBwAA",
    },
    Vector {
        kind: "p2tr",
        address: "bc1pve87s3l2levjmhetzr2f9xvep3y266xty0hnefmyv8tkxc3e4qssll2kdu",
        message: "XQMVC3YR6AOGZIHLSUQ2NSSBI2",
        keys: &["L5CuoheLtRPk2uVtg2Ph55QpJ3Q5yvsM3hm3ThuGdCuBwA1KS6ua"],
        witness_script: "",
        redeem_script: "",
        version: 2,
        locktime: 2016,
        sequence: 2016,
        signature: "fulAgAAAAABAROFPNY6Zt8hFK0YQq5Wb6wk/CnUYEPtQ0HTHDyzNROrAAAAAADgBwAAAQAAAAAAAAAAAWoBQNRdLOo5XZY0SBqAsLZNr/z3Bqrmo3OxVn7e4tD/OOD4H9U/L1unq5Nmdz+S1w7SHtt46bFwnd8xnRVan8BofFfgBwAA",
    },
    Vector {
        kind: "p2tr-time-lock",
        address: "bc1p6vffkx7vcyezrjq7pg9qqdjv7vmtanfhk8ukwsn4syejwmarmhxqp0rw5x",
        message: "AY2VOQOXYI5CN2EHZKLOX7ZI37",
        keys: &["Ky3KEGLA6cqhsWeBQkCEi5CjEvEP1BBR9Y5iipU6XEo6UfLXvh3e"],
        witness_script: "6320ad87d784e921d02bf0b89a41f8eded6a5d8409f3b4bfb935fc0e0f4e519c42206702e007b275202632e7e2d979cad802f02353c884d79a0e2bc7d72dc4f79dc1130f101bdfa14068ac",
        redeem_script: "",
        version: 2,
        locktime: 2016,
        sequence: 2016,
        signature: "fulAgAAAAABAaza7/ukfX9ZdxCUvK7CPJgADDdPdF7ikXVKWctd5EHrAAAAAADgBwAAAQAAAAAAAAAAAWoEQPvuT0enYGwsab2lsPZU0U3OcRkGng+o/PAt4QU2lc8hG7lTUmflkt0To+eoipv2vptf0TlGOBCsKU5xE3kXKcMAS2MgrYfXhOkh0CvwuJpB+O3tal2ECfO0v7k1/A4PTlGcQiBnAuAHsnUgJjLn4tl5ytgC8CNTyITXmg4rx9ctxPedwRMPEBvfoUBorCHBJjLn4tl5ytgC8CNTyITXmg4rx9ctxPedwRMPEBvfoUDgBwAA",
    },
    Vector {
        kind: "p2sh-p2wpkh",
        address: "32Utb7Seg6EXq7UesMNJXhQ1gdohYNyzQ9",
        message: "EMYGZHEY3LIANYKCR7XJF3NMFQ",
        keys: &["L1n3XXc2AAVq8puHyQNL9NmVNRDUox1ENeuk7muALGrEo85wGQag"],
        witness_script: "",
        redeem_script: "0014b2fe1a431ff28b022e31db94e66f651a3b5c6d59",
        version: 2,
        locktime: 2016,
        sequence: 2016,
        signature: "fulAgAAAAABAe5xLNMlYQH4OGjJ3h4lqQaVp0Cic7mwxkvyWswqFMXeAAAAABcWABSy/hpDH/KLAi4x25Tmb2UaO1xtWeAHAAABAAAAAAAAAAABagJHMEQCIDEleqb0n1R5c21TGkWRXNFae98wbwI0QOyh/YmRuQX1AiAcv1MhyTzPOVgZ1VIwuu0tDxrVJUHK8lhOUOXpsZnGwwEhAsjeDEoWX8hvEC8A/692yGQsPh6JBO8Zf4aITEQsKAcJ4AcAAA==",
    },
    Vector {
        kind: "p2wsh-time-lock",
        address: "bc1qhqcmw7ud03vqde3pe6hzajaylhucmlatrkcztzpnk8vpgvhg9dzq5ydark",
        message: "MGKMA2MJUBDHT55J7MHOLM7UPE",
        keys: &["L2FywTTh95vtPd8H2BPxFFAAR4WpuDZKygh3py6KP31zRa99PHDT"],
        witness_script: "632103ad87d784e921d02bf0b89a41f8eded6a5d8409f3b4bfb935fc0e0f4e519c42206702e007b275210386461afa1d2a0a9e83f6587df9ba9a268a686e7b5640928e6991a6b09afae97268ac",
        redeem_script: "",
        version: 2,
        locktime: 2016,
        sequence: 2016,
        signature: "fulAgAAAAABAYYJeOOOi3c33O+dholAwiF51Amy/E0qIf3ew2vFtDtTAAAAAADgBwAAAQAAAAAAAAAAAWoDSDBFAiEA64MwD2HkJjPLPAc2u5ia6ZdwCVO3okzVqGPEXnuJGZQCIE27BGOBQTdwJ2M/Wdsm6nFVunqaj+xZBSG/g/64FMbtAQBNYyEDrYfXhOkh0CvwuJpB+O3tal2ECfO0v7k1/A4PTlGcQiBnAuAHsnUhA4ZGGvodKgqeg/ZYffm6miaKaG57VkCSjmmRprCa+ulyaKzgBwAA",
    },
    Vector {
        kind: "p2wsh-multisig-2of2",
        address: "bc1qg8r3cl47rrr75dwvr7jhzdukptegnmq8v0nmjd2jdn4qvlczqkts0rqtav",
        message: "QXYOWYWO7ZGJC4OPNC367HBUQF",
        keys: &[
            "L14bn1tSDZUKYLLiTConCRHbqzGef8eqB2tU5PBPFBkyPLUyob7V",
            "KyJnWYygb7P2P8khWyDMW9yFGA3dUe7kpkEHtLbzY6cfvvn9T5CS",
        ],
        witness_script: "52210244f7cb842a4ce4f352ce4062ae5e0a5d60d6faa0b07b62c2063484aa5297bbce210234eed6190efc47716b953a050b563f8b2b523addea955ae43351dd2a92aa49f452ae",
        redeem_script: "",
        version: 2,
        locktime: 2016,
        sequence: 2016,
        signature: "fulAgAAAAABAXshuDM6YKy1LClwk1ZOM5egX7RTFPOCvtxJkYFYk/FEAAAAAADgBwAAAQAAAAAAAAAAAWoEAEgwRQIhAI9uOxvqmBV0pldOoKWnSYhjobNhP4F+gxO0QlOdGtxFAiBROcNruLigZE4lj1DJEh8yGrqS00MeW463EO78TsaRFgFIMEUCIQCAhIqYuU4wDA2AYsU+QDVyucH4Tm/NSDP2+txyPMKEkAIgfuGlSh7ncxb2yV3S3aOF5uwHGqtIZjp3b4HW0d35EckBR1IhAkT3y4QqTOTzUs5AYq5eCl1g1vqgsHtiwgY0hKpSl7vOIQI07tYZDvxHcWuVOgULVj+LK1I63eqVWuQzUd0qkqpJ9FKu4AcAAA==",
    },
    Vector {
        kind: "p2wsh-multisig-3of3",
        address: "bc1q8vy6jhfe8ca0uruvr4aqkjk75dpg5m30rnwatg60uhya00dhlyqs2xvt2a",
        message: "3VJANNKSXPLND6YRKG6CUEUZXX",
        keys: &[
            "L5QcX4UxGQByfgW6YTVWovLUxSSWSyQksGNfAJAhP36hTRRGWyiU",
            "Kzp3Vm4kEdakPrfPfGDq3SEeSeBhX3GPwqacMf1wLFLPEZaMjy57",
            "L3xZwreL3S4C5V3wLaNYSFTsZiC2YW7ao94y2omZvpkBEyP5y3PY",
        ],
        witness_script: "5321022506f12c84db93ed3e896b4d58807b341b7d5eb51d79a11763836249b3a1dfe4210305b153afc370cd8f2e522e6a435cf5e9726376bf556752c1a43704956af22305210242f20cbe0540cbe3d1323cf61659f236b89c2ae593ddb7e42080597994d216e053ae",
        redeem_script: "",
        version: 2,
        locktime: 2016,
        sequence: 2016,
        signature: "fulAgAAAAABAU2vSmP5XYqecVKygaRRribDp5piMoVxUkxUnFSff8kRAAAAAADgBwAAAQAAAAAAAAAAAWoFAEgwRQIhAKBSw74gHlx272y4RzyU/ap7iNO5rmB6XXgBOy3Qsc/EAiBUnSrF/XhvuvAwi/mMme0JDpuCvl+oZ9C4f3H8OemXCAFIMEUCIQDK3wH0l2AvJ5FZ923ZMJkY1z0MBh1Nee9wjK7tVxFz5gIgdC1XBD/IdBPtx1xmyvSFhbIJlvnz98fPTm50K6KaXpEBSDBFAiEAyP3nXTzXrTmzq54x8jAY02ERHycEYzYqT9cpRTeEWg4CIHxRk3e3oPrM9oCZ8xcgNQ3lRhyc+G0qdDIl6qa8SN4AAWlTIQIlBvEshNuT7T6Ja01YgHs0G31etR15oRdjg2JJs6Hf5CEDBbFTr8NwzY8uUi5qQ1z16XJjdr9VZ1LBpDcElWryIwUhAkLyDL4FQMvj0TI89hZZ8ja4nCrlk9235CCAWXmU0hbgU67gBwAA",
    },
    Vector {
        kind: "p2sh-p2wsh-multisig-2of2",
        address: "3PGZjFkYBL1m9WBWkWbCW5FEFTaS1Hj4EB",
        message: "NQVRV3DJYLKBANM3OPTNBULEU3",
        keys: &[
            "L246N8J5x5ehwjoz97ZfHXBCELxGcK2jqRFinReMBcRnqH1X4zdc",
            "L1WzdMN476EHhwsDLHJwVHZKrwVLFFsdvNoZFsZVk2Mb5rKst2Et",
        ],
        witness_script: "522103fb824153fc000a213c5456d01780d1f292a0cfbfbc5f6f8f1dc713706c5519d12103db88ce9fb8081e50460beb37539741b0667d6f2439dd1ca283d63182421c10b152ae",
        redeem_script: "0020e4911fc3b1e5f2f865c13edc47bc77a15231edfbd5e3466640831baea26002e1",
        version: 2,
        locktime: 2016,
        sequence: 2016,
        signature: "fulAgAAAAABAVscdBvYDFN98A//Rt/fAWcN7mdM0x2yWzBjC33c7X5HAAAAACMiACDkkR/DseXy+GXBPtxHvHehUjHt+9XjRmZAgxuuomAC4eAHAAABAAAAAAAAAAABagQASDBFAiEA47YK5XeIGBMQC9bCfWb+IIfirIWlqAzQVc6E/lgBPZICIA0k/EO2t3YhqmYR5WdXUBGgAzR+IqgZ5/mxvj+4UoDTAUgwRQIhAPCIVZCSoIaOjY9BzYIXWEvbhpOl4JR88p/xYVoZObd6AiADyJXNqpDg/Lc2viPX14N2d0jQdEjamY4SmiU7GNbIOgFHUiED+4JBU/wACiE8VFbQF4DR8pKgz7+8X2+PHccTcGxVGdEhA9uIzp+4CB5QRgvrN1OXQbBmfW8kOd0cooPWMYJCHBCxUq7gBwAA",
    },
    Vector {
        kind: "p2sh-multisig-2of2",
        address: "3Nye4j1GUFqCEBR3do2KEFZAs9oLe8NZ6X",
        message: "7OKFLKRXSP6J42VQOMSG7MVXEP",
        keys: &[
            "L5Teubyzf4mFSMHGCzADK42oRi9xz45qhBrYx2Xs8uCY6WyrymT5",
            "L4HsBh1Rb5DWP5Hf82tPw3whgwFyt8hdRTChxZQE4HzWfdbVgiWT",
        ],
        witness_script: "",
        redeem_script: "52210384a8dc6ff3efd7fec062eb73397c2079cd3cc300ff57088f9b9f0b734c63a21821021c9c8e9c1d06e3f7de8ad05c01f5080b2b81292eb29c4cdbe14f43838256141652ae",
        version: 2,
        locktime: 2016,
        sequence: 2016,
        signature: "fulAgAAAAEvAyd4zsoz8gcVU5H19GLYokTAN5PxuKCBlEPjODJ86gAAAADaAEcwRAIgT6rcfxgCmG6b3DpzNV6UG0jiCQGclG9sfiSpV45HDXMCIGgtqjFBuJ7rbi+cgnG0TZiKZaxMk0KI+gQd0pHJfEYCAUgwRQIhANCvCLjGMuZMzH+nCEkNhWhR45T6QRYMLin8utpuF9r1AiBTjG2NLjkre7ec+HPg8UUhK1jL1vgq7YKjq5ROv+h07AFHUiEDhKjcb/Pv1/7AYutzOXwgec08wwD/VwiPm58Lc0xjohghAhycjpwdBuP33orQXAH1CAsrgSkuspxM2+FPQ4OCVhQWUq7gBwAAAQAAAAAAAAAAAWrgBwAA",
    },
];

/// The `error` vectors of both files: (description, address, message,
/// signature).
const ERRORS: &[(&str, &str, &str, &str)] = &[
    (
        "invalid base64 encoding",
        "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        "",
        "not-valid-base64!!!",
    ),
    (
        "empty signature",
        "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        "",
        "",
    ),
    (
        "wrong message for valid simple p2wpkh signature (empty message was signed)",
        "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        "Wrong message that was not signed",
        "smpAkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=",
    ),
    (
        "wrong address for valid simple p2wpkh signature (signed for different address)",
        "bc1qp0ahvfh83088w49k405szqgg4f3pptr7p2g06tdxfjcd40z4lh4q95lsz9",
        "",
        "smpAkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=",
    ),
    (
        "empty witness stack (single zero byte)",
        "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        "",
        "smpAA==",
    ),
    (
        "wrong message for valid simple p2wsh 3-of-3 multisig signature",
        "bc1qp0ahvfh83088w49k405szqgg4f3pptr7p2g06tdxfjcd40z4lh4q95lsz9",
        "This is not the message that was signed",
        "smpBQBHMEQCIFX9aaqPJWq2Ff2kpen5bFDTid+ehgUOpHV0LfjncXy4AiA3GNicF7aKPzdpa9PCpmaYQs3pHd+qbvvhXdxOCKCAMAFIMEUCIQD/ELXg6CNYyUQijCg96JtgvgjZb9dsl1Ctof4QAeyTcQIgVM/1AAblFl/DCt6A1gJg+T/i2qU5SQD09+chFJzolRwBSDBFAiEAlqRfSFyWNVQhvaCnmeV5tyneiCWMTcFbuujoD/pFa3wCIGnZjfQb8NolSYq9asV+ZeBSkCGHJcqnaV4JYS5MYPEGAWlTIQJ1aLEfEi/4p7wcV+XHZCBVvGGJZ7L3v+jhH+mZA8lN0yECCovfec+kIdllXpKCgA8RX/HZ2x5yHOtCSKP8/sf6pnwhAwxSng6kCgCXXSAmJOOZFdr3vdK3HzGqCFloOHgc5fM6U64=",
    ),
    (
        "invalid signature prefix",
        "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        "",
        "fooAA==",
    ),
    (
        "incorrect prefix type",
        "bc1pyrgrm6cu6n54jrvkdjd9rvyd3xfyu84s2623awu2srn6mxhscwpsm5644w",
        "incorrect prefix",
        "fulAUDZwFXUp+adN+/UZj5dVrGAbB3zKs1Vcalz5fCF9srxS63eSWNGvH1NYbrBkPt1BJDUyWUz9zgUxfc63/QheT6M",
    ),
    (
        "wrong message for p2wpkh simple signature",
        "bc1qqthe0hz8klx90e7stf6shclhsvqd5ly96pn53v",
        "EFGJ4AZYXDV7NDUDSUDB3NCDUC",
        "smpAkgwRQIhALC6hdfxNy1n45d7UXSskRBdfZW0Al259E1kDMpipdYkAiAJPfZqb+WurZuf1apU5xeE6Igui9dvt5tihQLDvxlY1AEhAqbnruyo677ktQjio7XOchO3w51Dh9AbRVngha5jtNfT",
    ),
    (
        "wrong signer for p2wpkh simple signature",
        "bc1qgg6lpr05az2l5kz402ddz5ez7fdu25kgmd40lf",
        "2V6TUTMSH4VQ3Z7WZWKYD7DFNH",
        "smpAkgwRQIhALC6hdfxNy1n45d7UXSskRBdfZW0Al259E1kDMpipdYkAiAJPfZqb+WurZuf1apU5xeE6Igui9dvt5tihQLDvxlY1AEhAqbnruyo677ktQjio7XOchO3w51Dh9AbRVngha5jtNfT",
    ),
    (
        "wrong message for p2tr simple signature",
        "bc1pcquvhrqv0q68t4m0hfq6tpn006qrskyc7yrqnp2uyrf2emg3wynsdjyk38",
        "56VM6YK6Y76XTBXNPITF232EPX",
        "smpAUB6B2Rbupzua8LTQIF06516wzl+cwKy1be8RgoiW0riyXdKwe6GTz/5Hnb37m67pJwIKCh+D5jDueG6KpvYpmu8",
    ),
    (
        "wrong signer for p2tr simple signature",
        "bc1pltvk000nd54v3hrrcn7lsffdra72hphpm40rhzf9hn8arqkgermq2p9029",
        "PURVOQ544B6HUATVBJZN5EZJUU",
        "smpAUB6B2Rbupzua8LTQIF06516wzl+cwKy1be8RgoiW0riyXdKwe6GTz/5Hnb37m67pJwIKCh+D5jDueG6KpvYpmu8",
    ),
    (
        "wrong message for p2wsh-multisig-2of2 simple signature",
        "bc1qw6g0rgrpuxvj4edkwtvzpmt3c5m08mhp8nuk3mrk4erufvlczp5ssdscjd",
        "DL2KXDPQAN63YIQPIP34O3XYVX",
        "smpBABIMEUCIQCKl1f9Cj26k0fFWE48+O4ibhYJYPytbDZWJRaaG9BybwIgCbk+3BViWkpuu2RI+41dwtlQ/m/01G860pTFCzDFfokBSDBFAiEA0O77DJsaM7IO+Ht06sp3umzXB64CNNOwf2isZuPfdmwCIGlggOwRSkXsqlPhE1gMdd5hf7ycL33Orfrr4v/XnMGSAUdSIQNsu/OwZurHvJMoiJoSAmmCHLoqIc5Wblh+rek+7rhASCECgYVkUspeAxwRfM6v4GRBhN/gGxTfpPqZuOlBIYZxTJZSrg==",
    ),
    (
        "wrong signer for p2wsh-multisig-2of2 simple signature",
        "bc1q47vnwr6fsarstmmw89wrkvl89540sn5g79x75ms8aly9rrsnq8eqh3v9gz",
        "G7ZTXXOVJFHGDD6XYJAGBAMT5A",
        "smpBABIMEUCIQCKl1f9Cj26k0fFWE48+O4ibhYJYPytbDZWJRaaG9BybwIgCbk+3BViWkpuu2RI+41dwtlQ/m/01G860pTFCzDFfokBSDBFAiEA0O77DJsaM7IO+Ht06sp3umzXB64CNNOwf2isZuPfdmwCIGlggOwRSkXsqlPhE1gMdd5hf7ycL33Orfrr4v/XnMGSAUdSIQNsu/OwZurHvJMoiJoSAmmCHLoqIc5Wblh+rek+7rhASCECgYVkUspeAxwRfM6v4GRBhN/gGxTfpPqZuOlBIYZxTJZSrg==",
    ),
    (
        "wrong message for p2wsh-multisig-3of3 simple signature",
        "bc1qazhmhwl9sxgjmwnd96hh926s3x5l0cf64yy6hvyn6qms438x550qy5sgva",
        "UKLIJM5HKKQEIFJ44R7UIQFMYL",
        "smpBQBHMEQCICNI6H6b+VCZV9Z2H6EW5hPrE1buC6SJuy2ljSNmQlGfAiASbm5UrA8KH6TwF6evx7COV+i27ubiq2v9TyLYPOO63gFIMEUCIQCMOFnJbg0sy88G6wUXjv5stjVgfvAokOogWsisdkAnlAIgETfBw7kJhISFu9vIomFcEF/1NsN6c0h3KjNcpmNAZtMBSDBFAiEA/lUU+wBeA3prt8vHRpcQN763OYZ8L61DfN0QI/gkHpMCIB2qHwgoXNTH0sdqeAMD2ah7dSTie2bflax3Q3I/GibQAWlTIQKo003Zjj9Jg/kT7sOA7cTdIKmzsrIYBAuPd9hj8FZuHCEC6BdalMtwbjcx2vJjVelv7BJml0rY7Q5ze+PWen6tb5shAytperlYBs69tbn86t3pINqXy0NzttKZKi6Y8X+USQXaU64=",
    ),
    (
        "wrong signer for p2wsh-multisig-3of3 simple signature",
        "bc1qnckc2q6804depn2240l66p93e0mscp7vd9ndptfuznex86ehpcvseq6e8a",
        "Z3SB7SRL555ZGOHVMYT5WG7RIZ",
        "smpBQBHMEQCICNI6H6b+VCZV9Z2H6EW5hPrE1buC6SJuy2ljSNmQlGfAiASbm5UrA8KH6TwF6evx7COV+i27ubiq2v9TyLYPOO63gFIMEUCIQCMOFnJbg0sy88G6wUXjv5stjVgfvAokOogWsisdkAnlAIgETfBw7kJhISFu9vIomFcEF/1NsN6c0h3KjNcpmNAZtMBSDBFAiEA/lUU+wBeA3prt8vHRpcQN763OYZ8L61DfN0QI/gkHpMCIB2qHwgoXNTH0sdqeAMD2ah7dSTie2bflax3Q3I/GibQAWlTIQKo003Zjj9Jg/kT7sOA7cTdIKmzsrIYBAuPd9hj8FZuHCEC6BdalMtwbjcx2vJjVelv7BJml0rY7Q5ze+PWen6tb5shAytperlYBs69tbn86t3pINqXy0NzttKZKi6Y8X+USQXaU64=",
    ),
    (
        "wrong message for p2pkh full signature",
        "13vU5PUSuArDXJdCWZvUFEbgJ2wcmtSJWn",
        "TCHG6CQ5E2T5S4S7DPLAEFVDY2",
        "fulAgAAAAGn3Z6t/gsHNyHdgZTOVro0Hej+qbd/ilU1ACalKoHX3gAAAABqRzBEAiB+8t/tm8Jm6zYv9JGZZVlAUjmqg7ZglIA39U+bim8EKQIgDv3E5cHOagN+xYgN3ZQjTYlAJp/WyslwJWuFP1TmM3IBIQJcPK2h9SY+Ki1oussvHnMdFAhJgsYBFPl+rNcMv9P1ROAHAAABAAAAAAAAAAABauAHAAA=",
    ),
    (
        "wrong signer for p2pkh full signature",
        "1BxMhvfWLnGLqVhJ3j39oDBk7qf5D86BFe",
        "MOISC5NCQ42ADH2SUXLELUJOWH",
        "fulAgAAAAGn3Z6t/gsHNyHdgZTOVro0Hej+qbd/ilU1ACalKoHX3gAAAABqRzBEAiB+8t/tm8Jm6zYv9JGZZVlAUjmqg7ZglIA39U+bim8EKQIgDv3E5cHOagN+xYgN3ZQjTYlAJp/WyslwJWuFP1TmM3IBIQJcPK2h9SY+Ki1oussvHnMdFAhJgsYBFPl+rNcMv9P1ROAHAAABAAAAAAAAAAABauAHAAA=",
    ),
    (
        "wrong message for p2wpkh full signature",
        "bc1qrqtlzcq86850yzgsyq9sssawx2qxlx5yq3xpkd",
        "VENQMXVEGEJAAXJV5V24T6G5UU",
        "fulAgAAAAABAUrfzHHOLAKmgCIFSTT3krp+cQxj1BDPBN4GBg3tRmFXAAAAAADgBwAAAQAAAAAAAAAAAWoCSDBFAiEAjYj85zyhQKa9DbMO0reDwdhkNwKJkF3q2qFcijXDgMUCIAaQ75s3fwqrCeYIUJugLvhxZFxQIVquGN90vIKCW3QLASEDMurnDzvc0zABUwVwCADfGXoDx/M3SQnYt7e3IHDoU3PgBwAA",
    ),
    (
        "wrong signer for p2wpkh full signature",
        "bc1q55chmwm4x8aeye0h9c0mryra2ly8k8fh3scqgj",
        "KLE5MMJBTNF4AVZXIO3GIL5UWF",
        "fulAgAAAAABAUrfzHHOLAKmgCIFSTT3krp+cQxj1BDPBN4GBg3tRmFXAAAAAADgBwAAAQAAAAAAAAAAAWoCSDBFAiEAjYj85zyhQKa9DbMO0reDwdhkNwKJkF3q2qFcijXDgMUCIAaQ75s3fwqrCeYIUJugLvhxZFxQIVquGN90vIKCW3QLASEDMurnDzvc0zABUwVwCADfGXoDx/M3SQnYt7e3IHDoU3PgBwAA",
    ),
    (
        "wrong message for p2tr full signature",
        "bc1pve87s3l2levjmhetzr2f9xvep3y266xty0hnefmyv8tkxc3e4qssll2kdu",
        "P2RQWD264CW7Z5ZSSSDRW2JEDB",
        "fulAgAAAAABAROFPNY6Zt8hFK0YQq5Wb6wk/CnUYEPtQ0HTHDyzNROrAAAAAADgBwAAAQAAAAAAAAAAAWoBQNRdLOo5XZY0SBqAsLZNr/z3Bqrmo3OxVn7e4tD/OOD4H9U/L1unq5Nmdz+S1w7SHtt46bFwnd8xnRVan8BofFfgBwAA",
    ),
    (
        "wrong signer for p2tr full signature",
        "bc1py2f3exluva2yqa877qnsj3vk4lm8yatw0up4fhrx04hf8ns87weswck94p",
        "XQMVC3YR6AOGZIHLSUQ2NSSBI2",
        "fulAgAAAAABAROFPNY6Zt8hFK0YQq5Wb6wk/CnUYEPtQ0HTHDyzNROrAAAAAADgBwAAAQAAAAAAAAAAAWoBQNRdLOo5XZY0SBqAsLZNr/z3Bqrmo3OxVn7e4tD/OOD4H9U/L1unq5Nmdz+S1w7SHtt46bFwnd8xnRVan8BofFfgBwAA",
    ),
    (
        "wrong message for p2tr-time-lock full signature",
        "bc1p6vffkx7vcyezrjq7pg9qqdjv7vmtanfhk8ukwsn4syejwmarmhxqp0rw5x",
        "ATGH7VC42BMKAAJAMBG3KNGQGR",
        "fulAgAAAAABAaza7/ukfX9ZdxCUvK7CPJgADDdPdF7ikXVKWctd5EHrAAAAAADgBwAAAQAAAAAAAAAAAWoEQPvuT0enYGwsab2lsPZU0U3OcRkGng+o/PAt4QU2lc8hG7lTUmflkt0To+eoipv2vptf0TlGOBCsKU5xE3kXKcMAS2MgrYfXhOkh0CvwuJpB+O3tal2ECfO0v7k1/A4PTlGcQiBnAuAHsnUgJjLn4tl5ytgC8CNTyITXmg4rx9ctxPedwRMPEBvfoUBorCHBJjLn4tl5ytgC8CNTyITXmg4rx9ctxPedwRMPEBvfoUDgBwAA",
    ),
    (
        "wrong signer for p2tr-time-lock full signature",
        "bc1pfncmfyycsv5zpnrzy3hj7qna989kymm2ekps7ph2mwwyftjy3d6s2esen0",
        "AY2VOQOXYI5CN2EHZKLOX7ZI37",
        "fulAgAAAAABAaza7/ukfX9ZdxCUvK7CPJgADDdPdF7ikXVKWctd5EHrAAAAAADgBwAAAQAAAAAAAAAAAWoEQPvuT0enYGwsab2lsPZU0U3OcRkGng+o/PAt4QU2lc8hG7lTUmflkt0To+eoipv2vptf0TlGOBCsKU5xE3kXKcMAS2MgrYfXhOkh0CvwuJpB+O3tal2ECfO0v7k1/A4PTlGcQiBnAuAHsnUgJjLn4tl5ytgC8CNTyITXmg4rx9ctxPedwRMPEBvfoUBorCHBJjLn4tl5ytgC8CNTyITXmg4rx9ctxPedwRMPEBvfoUDgBwAA",
    ),
    (
        "wrong message for p2sh-p2wpkh full signature",
        "32Utb7Seg6EXq7UesMNJXhQ1gdohYNyzQ9",
        "CPVOBEXDTFAXS6N4YASD753CZV",
        "fulAgAAAAABAe5xLNMlYQH4OGjJ3h4lqQaVp0Cic7mwxkvyWswqFMXeAAAAABcWABSy/hpDH/KLAi4x25Tmb2UaO1xtWeAHAAABAAAAAAAAAAABagJHMEQCIDEleqb0n1R5c21TGkWRXNFae98wbwI0QOyh/YmRuQX1AiAcv1MhyTzPOVgZ1VIwuu0tDxrVJUHK8lhOUOXpsZnGwwEhAsjeDEoWX8hvEC8A/692yGQsPh6JBO8Zf4aITEQsKAcJ4AcAAA==",
    ),
    (
        "wrong signer for p2sh-p2wpkh full signature",
        "3QMEQj2LTUtKKR1UatUK44z1NwrWrcVSGh",
        "EMYGZHEY3LIANYKCR7XJF3NMFQ",
        "fulAgAAAAABAe5xLNMlYQH4OGjJ3h4lqQaVp0Cic7mwxkvyWswqFMXeAAAAABcWABSy/hpDH/KLAi4x25Tmb2UaO1xtWeAHAAABAAAAAAAAAAABagJHMEQCIDEleqb0n1R5c21TGkWRXNFae98wbwI0QOyh/YmRuQX1AiAcv1MhyTzPOVgZ1VIwuu0tDxrVJUHK8lhOUOXpsZnGwwEhAsjeDEoWX8hvEC8A/692yGQsPh6JBO8Zf4aITEQsKAcJ4AcAAA==",
    ),
    (
        "wrong message for p2wsh-time-lock full signature",
        "bc1qhqcmw7ud03vqde3pe6hzajaylhucmlatrkcztzpnk8vpgvhg9dzq5ydark",
        "QMSIBU4KPG4CGHGBGFRFHXVYLR",
        "fulAgAAAAABAYYJeOOOi3c33O+dholAwiF51Amy/E0qIf3ew2vFtDtTAAAAAADgBwAAAQAAAAAAAAAAAWoDSDBFAiEA64MwD2HkJjPLPAc2u5ia6ZdwCVO3okzVqGPEXnuJGZQCIE27BGOBQTdwJ2M/Wdsm6nFVunqaj+xZBSG/g/64FMbtAQBNYyEDrYfXhOkh0CvwuJpB+O3tal2ECfO0v7k1/A4PTlGcQiBnAuAHsnUhA4ZGGvodKgqeg/ZYffm6miaKaG57VkCSjmmRprCa+ulyaKzgBwAA",
    ),
    (
        "wrong signer for p2wsh-time-lock full signature",
        "bc1qlcg74qa5r0ltu6zruahaap3keqsksad6kpstqyysxu0y7tkz2jlqepjywu",
        "MGKMA2MJUBDHT55J7MHOLM7UPE",
        "fulAgAAAAABAYYJeOOOi3c33O+dholAwiF51Amy/E0qIf3ew2vFtDtTAAAAAADgBwAAAQAAAAAAAAAAAWoDSDBFAiEA64MwD2HkJjPLPAc2u5ia6ZdwCVO3okzVqGPEXnuJGZQCIE27BGOBQTdwJ2M/Wdsm6nFVunqaj+xZBSG/g/64FMbtAQBNYyEDrYfXhOkh0CvwuJpB+O3tal2ECfO0v7k1/A4PTlGcQiBnAuAHsnUhA4ZGGvodKgqeg/ZYffm6miaKaG57VkCSjmmRprCa+ulyaKzgBwAA",
    ),
    (
        "wrong message for p2wsh-multisig-2of2 full signature",
        "bc1qg8r3cl47rrr75dwvr7jhzdukptegnmq8v0nmjd2jdn4qvlczqkts0rqtav",
        "OANRY57VZNHOXZNYGCGZM5ADYG",
        "fulAgAAAAABAXshuDM6YKy1LClwk1ZOM5egX7RTFPOCvtxJkYFYk/FEAAAAAADgBwAAAQAAAAAAAAAAAWoEAEgwRQIhAI9uOxvqmBV0pldOoKWnSYhjobNhP4F+gxO0QlOdGtxFAiBROcNruLigZE4lj1DJEh8yGrqS00MeW463EO78TsaRFgFIMEUCIQCAhIqYuU4wDA2AYsU+QDVyucH4Tm/NSDP2+txyPMKEkAIgfuGlSh7ncxb2yV3S3aOF5uwHGqtIZjp3b4HW0d35EckBR1IhAkT3y4QqTOTzUs5AYq5eCl1g1vqgsHtiwgY0hKpSl7vOIQI07tYZDvxHcWuVOgULVj+LK1I63eqVWuQzUd0qkqpJ9FKu4AcAAA==",
    ),
    (
        "wrong signer for p2wsh-multisig-2of2 full signature",
        "bc1qan5sys8u4cpvgutt70fn2tgweu7as9aw0slljuz86x4nyr8myvjsgz3q2v",
        "QXYOWYWO7ZGJC4OPNC367HBUQF",
        "fulAgAAAAABAXshuDM6YKy1LClwk1ZOM5egX7RTFPOCvtxJkYFYk/FEAAAAAADgBwAAAQAAAAAAAAAAAWoEAEgwRQIhAI9uOxvqmBV0pldOoKWnSYhjobNhP4F+gxO0QlOdGtxFAiBROcNruLigZE4lj1DJEh8yGrqS00MeW463EO78TsaRFgFIMEUCIQCAhIqYuU4wDA2AYsU+QDVyucH4Tm/NSDP2+txyPMKEkAIgfuGlSh7ncxb2yV3S3aOF5uwHGqtIZjp3b4HW0d35EckBR1IhAkT3y4QqTOTzUs5AYq5eCl1g1vqgsHtiwgY0hKpSl7vOIQI07tYZDvxHcWuVOgULVj+LK1I63eqVWuQzUd0qkqpJ9FKu4AcAAA==",
    ),
    (
        "wrong message for p2wsh-multisig-3of3 full signature",
        "bc1q8vy6jhfe8ca0uruvr4aqkjk75dpg5m30rnwatg60uhya00dhlyqs2xvt2a",
        "UZQGB4YTYIS3PRT3UUOCO3YCX3",
        "fulAgAAAAABAU2vSmP5XYqecVKygaRRribDp5piMoVxUkxUnFSff8kRAAAAAADgBwAAAQAAAAAAAAAAAWoFAEgwRQIhAKBSw74gHlx272y4RzyU/ap7iNO5rmB6XXgBOy3Qsc/EAiBUnSrF/XhvuvAwi/mMme0JDpuCvl+oZ9C4f3H8OemXCAFIMEUCIQDK3wH0l2AvJ5FZ923ZMJkY1z0MBh1Nee9wjK7tVxFz5gIgdC1XBD/IdBPtx1xmyvSFhbIJlvnz98fPTm50K6KaXpEBSDBFAiEAyP3nXTzXrTmzq54x8jAY02ERHycEYzYqT9cpRTeEWg4CIHxRk3e3oPrM9oCZ8xcgNQ3lRhyc+G0qdDIl6qa8SN4AAWlTIQIlBvEshNuT7T6Ja01YgHs0G31etR15oRdjg2JJs6Hf5CEDBbFTr8NwzY8uUi5qQ1z16XJjdr9VZ1LBpDcElWryIwUhAkLyDL4FQMvj0TI89hZZ8ja4nCrlk9235CCAWXmU0hbgU67gBwAA",
    ),
    (
        "wrong signer for p2wsh-multisig-3of3 full signature",
        "bc1qma94rw0f5t4l64wc6xfrjuuatqn6klcwmxvls86y9k4rjvva40wqr8u0cq",
        "3VJANNKSXPLND6YRKG6CUEUZXX",
        "fulAgAAAAABAU2vSmP5XYqecVKygaRRribDp5piMoVxUkxUnFSff8kRAAAAAADgBwAAAQAAAAAAAAAAAWoFAEgwRQIhAKBSw74gHlx272y4RzyU/ap7iNO5rmB6XXgBOy3Qsc/EAiBUnSrF/XhvuvAwi/mMme0JDpuCvl+oZ9C4f3H8OemXCAFIMEUCIQDK3wH0l2AvJ5FZ923ZMJkY1z0MBh1Nee9wjK7tVxFz5gIgdC1XBD/IdBPtx1xmyvSFhbIJlvnz98fPTm50K6KaXpEBSDBFAiEAyP3nXTzXrTmzq54x8jAY02ERHycEYzYqT9cpRTeEWg4CIHxRk3e3oPrM9oCZ8xcgNQ3lRhyc+G0qdDIl6qa8SN4AAWlTIQIlBvEshNuT7T6Ja01YgHs0G31etR15oRdjg2JJs6Hf5CEDBbFTr8NwzY8uUi5qQ1z16XJjdr9VZ1LBpDcElWryIwUhAkLyDL4FQMvj0TI89hZZ8ja4nCrlk9235CCAWXmU0hbgU67gBwAA",
    ),
    (
        "wrong message for p2sh-p2wsh-multisig-2of2 full signature",
        "3PGZjFkYBL1m9WBWkWbCW5FEFTaS1Hj4EB",
        "FOQHOIFXJVPFSGGBRLAX53D6R2",
        "fulAgAAAAABAVscdBvYDFN98A//Rt/fAWcN7mdM0x2yWzBjC33c7X5HAAAAACMiACDkkR/DseXy+GXBPtxHvHehUjHt+9XjRmZAgxuuomAC4eAHAAABAAAAAAAAAAABagQASDBFAiEA47YK5XeIGBMQC9bCfWb+IIfirIWlqAzQVc6E/lgBPZICIA0k/EO2t3YhqmYR5WdXUBGgAzR+IqgZ5/mxvj+4UoDTAUgwRQIhAPCIVZCSoIaOjY9BzYIXWEvbhpOl4JR88p/xYVoZObd6AiADyJXNqpDg/Lc2viPX14N2d0jQdEjamY4SmiU7GNbIOgFHUiED+4JBU/wACiE8VFbQF4DR8pKgz7+8X2+PHccTcGxVGdEhA9uIzp+4CB5QRgvrN1OXQbBmfW8kOd0cooPWMYJCHBCxUq7gBwAA",
    ),
    (
        "wrong signer for p2sh-p2wsh-multisig-2of2 full signature",
        "3DA7VZKYcuiaJFsDnzWjBDvh4VhBFZk6jg",
        "NQVRV3DJYLKBANM3OPTNBULEU3",
        "fulAgAAAAABAVscdBvYDFN98A//Rt/fAWcN7mdM0x2yWzBjC33c7X5HAAAAACMiACDkkR/DseXy+GXBPtxHvHehUjHt+9XjRmZAgxuuomAC4eAHAAABAAAAAAAAAAABagQASDBFAiEA47YK5XeIGBMQC9bCfWb+IIfirIWlqAzQVc6E/lgBPZICIA0k/EO2t3YhqmYR5WdXUBGgAzR+IqgZ5/mxvj+4UoDTAUgwRQIhAPCIVZCSoIaOjY9BzYIXWEvbhpOl4JR88p/xYVoZObd6AiADyJXNqpDg/Lc2viPX14N2d0jQdEjamY4SmiU7GNbIOgFHUiED+4JBU/wACiE8VFbQF4DR8pKgz7+8X2+PHccTcGxVGdEhA9uIzp+4CB5QRgvrN1OXQbBmfW8kOd0cooPWMYJCHBCxUq7gBwAA",
    ),
    (
        "wrong message for p2sh-multisig-2of2 full signature",
        "3Nye4j1GUFqCEBR3do2KEFZAs9oLe8NZ6X",
        "DAOHN7TAL75XRHJILGIO3RXAEM",
        "fulAgAAAAEvAyd4zsoz8gcVU5H19GLYokTAN5PxuKCBlEPjODJ86gAAAADaAEcwRAIgT6rcfxgCmG6b3DpzNV6UG0jiCQGclG9sfiSpV45HDXMCIGgtqjFBuJ7rbi+cgnG0TZiKZaxMk0KI+gQd0pHJfEYCAUgwRQIhANCvCLjGMuZMzH+nCEkNhWhR45T6QRYMLin8utpuF9r1AiBTjG2NLjkre7ec+HPg8UUhK1jL1vgq7YKjq5ROv+h07AFHUiEDhKjcb/Pv1/7AYutzOXwgec08wwD/VwiPm58Lc0xjohghAhycjpwdBuP33orQXAH1CAsrgSkuspxM2+FPQ4OCVhQWUq7gBwAAAQAAAAAAAAAAAWrgBwAA",
    ),
    (
        "wrong signer for p2sh-multisig-2of2 full signature",
        "3L9uCVRBUfLgKQQK366dmutgsp3GpCwYGE",
        "7OKFLKRXSP6J42VQOMSG7MVXEP",
        "fulAgAAAAEvAyd4zsoz8gcVU5H19GLYokTAN5PxuKCBlEPjODJ86gAAAADaAEcwRAIgT6rcfxgCmG6b3DpzNV6UG0jiCQGclG9sfiSpV45HDXMCIGgtqjFBuJ7rbi+cgnG0TZiKZaxMk0KI+gQd0pHJfEYCAUgwRQIhANCvCLjGMuZMzH+nCEkNhWhR45T6QRYMLin8utpuF9r1AiBTjG2NLjkre7ec+HPg8UUhK1jL1vgq7YKjq5ROv+h07AFHUiEDhKjcb/Pv1/7AYutzOXwgec08wwD/VwiPm58Lc0xjohghAhycjpwdBuP33orQXAH1CAsrgSkuspxM2+FPQ4OCVhQWUq7gBwAAAQAAAAAAAAAAAWrgBwAA",
    ),
];

fn hex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    hex::decode_to_slice(s, &mut out).unwrap();
    out
}

/// The key of a mainnet WIF (compressed or not; the checksum is not checked).
fn wif(s: &str) -> SecpPrivateKey {
    let mut buf = [0u8; 40];
    let n = crate::base58::decode_to_slice(s, &mut buf).unwrap();
    assert!(n == 37 || n == 38, "{s}");
    assert_eq!(buf[0], 0x80);
    SecpPrivateKey::from_bytes(buf[1..33].try_into().unwrap()).unwrap()
}

fn script_of(address: &str) -> Vec<u8> {
    decode_bitcoin_based_address("auto", address)
        .unwrap()
        .script
        .to_vec()
}

fn valid(v: Verification) -> (u32, u32) {
    match v {
        Verification::Valid { locktime, sequence } => (locktime, sequence),
        other => panic!("not valid: {other:?}"),
    }
}

const KEY: &str = "L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k";
const P2WPKH: &str = "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l";

/// The BIP's P2WPKH signatures: the first of each pair is ground to a low R
/// (Bitcoin Core's signer), the second is plain RFC 6979, as signed here.
#[test]
fn bip_p2wpkh_signing() {
    let key = wif(KEY);
    for (msg, ground, plain) in [
        (
            "",
            "smpAkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=",
            "smpAkgwRQIhAPkJ1Q4oYS0htvyuSFHLxRQpFAY56b70UvE7Dxazen0ZAiAtZfFz1S6T6I23MWI2lK/pcNTWncuyL8UL+oMdydVgzAEhAsfxIAMZZEKUPYWI4BruhAQjzFT8FSFSajuFwrDL1Yhy",
        ),
        (
            "Hello World",
            "smpAkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=",
            "smpAkgwRQIhAOzyynlqt93lOKJr+wmmxIens//zPzl9tqIOua93wO6MAiBi5n5EyAcPScOjf1lAqIUIQtr3zKNeavYabHyR8eGhowEhAsfxIAMZZEKUPYWI4BruhAQjzFT8FSFSajuFwrDL1Yhy",
        ),
    ] {
        assert_eq!(sign_simple(&key, P2WPKH, msg.as_bytes()).unwrap(), plain);
        for sig in [ground, plain] {
            assert_eq!(valid(verify(P2WPKH, sig, msg.as_bytes()).unwrap()), (0, 0));
            // the pre-prefix form verifies too
            assert!(
                verify(P2WPKH, &sig[3..], msg.as_bytes())
                    .unwrap()
                    .is_valid()
            );
            assert!(!verify(P2WPKH, sig, b"other").unwrap().is_valid());
        }
    }
}

/// rust-bitcoin/bip322 `simple_sign_taproot`: SIGHASH_ALL, zero aux.
#[test]
fn taproot_signing() {
    let key = wif(KEY);
    let addr = "bc1ppv609nr0vr25u07u95waq5lucwfm6tde4nydujnu8npg4q75mr5sxq8lt3";
    let script = script_of(addr);
    let opts = SignOptions::new().with_taproot_sighash_all();
    let sig = sign_script(&key, &script, None, b"Hello World", Format::Simple, &opts).unwrap();
    assert_eq!(
        sig,
        "smpAUHd69PrJQEv+oKTfZ8l+WROBHuy9HKrbFCJu7U1iK2iiEy1vMU5EfMtjc+VSHM7aU0SDbak5IUZRVno2P5mjSafAQ=="
    );
    assert!(verify(addr, &sig, b"Hello World").unwrap().is_valid());
    // SIGHASH_DEFAULT: 64 bytes
    let sig = sign_simple(&key, addr, b"Hello World").unwrap();
    let Signature::Simple(w) = decode_signature(&sig).unwrap() else {
        panic!()
    };
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].len(), 64);
    assert!(verify(addr, &sig, b"Hello World").unwrap().is_valid());
    assert!(!verify(addr, &sig, b"Hello world").unwrap().is_valid());
    // the same key does not sign for another taproot output
    assert_eq!(
        sign_simple(
            &key,
            "bc1pss0zhytly75awhm6x2hhvd5lnzv3vssgrf9axfheq8ldyzn88ges79fler",
            b""
        ),
        Err(Error::KeyNotInvolved)
    );
}

/// Every valid vector verifies, with its lock time and sequence; the
/// signatures of single keys are reproduced where they are deterministic.
#[test]
fn vectors_verify() {
    for v in VALID {
        let got = verify(v.address, v.signature, v.message.as_bytes());
        assert_eq!(
            got.map(valid),
            Ok((v.locktime, v.sequence)),
            "{} {}",
            v.kind,
            v.address
        );
        // a wrong message never verifies
        assert!(
            !verify(v.address, v.signature, b"wrong").unwrap().is_valid(),
            "{}",
            v.kind
        );
    }
}

/// The single-key vectors signed here: deterministic ECDSA reproduces them,
/// but for the low-R ground ones; btcd's BIP-340 nonces differ from the
/// zero-aux ones of this crate, so taproot signatures only verify.
#[test]
fn vectors_sign() {
    let mut reproduced = 0;
    for v in VALID {
        if v.keys.len() != 1 {
            continue;
        }
        let key = wif(v.keys[0]);
        let script = script_of(v.address);
        let inner = [v.witness_script, v.redeem_script]
            .into_iter()
            .find(|s| !s.is_empty())
            .map(hex);
        let format = if v.signature.starts_with(FULL_PREFIX) {
            Format::Full
        } else {
            Format::Simple
        };
        let opts = SignOptions::new()
            .with_version(v.version)
            .with_locktime(v.locktime)
            .with_sequence(v.sequence);
        let msg = v.message.as_bytes();
        let sig = match sign_script(&key, &script, inner.as_deref(), msg, format, &opts) {
            Ok(sig) => sig,
            Err(e) => {
                // time-locked scripts, which are not single-key templates
                assert!(v.kind.ends_with("time-lock"), "{}: {e:?}", v.kind);
                assert!(matches!(
                    e,
                    Error::KeyNotInvolved | Error::UnsupportedScript
                ));
                continue;
            }
        };
        assert_eq!(
            verify(v.address, &sig, msg).map(valid),
            Ok((v.locktime, v.sequence)),
            "{}",
            v.kind
        );
        if v.kind == "p2tr" {
            continue;
        }
        if sig == v.signature {
            reproduced += 1;
        } else {
            // a 71-byte DER signature, ground to a low R
            assert!(v.signature.starts_with("smpAkcwRAIg"), "{}", v.kind);
        }
    }
    assert_eq!(reproduced, 6);
}

/// A witness signed with any hash type, for the rule tests.
fn p2wpkh_witness(key: &SecpPrivateKey, msg: &[u8], hash_type: u8) -> (Vec<u8>, Vec<Vec<u8>>) {
    let pk = key.public_key().serialize_compressed();
    let mut script = vec![0x00, 0x14];
    script.extend_from_slice(&hash160(&pk));
    let inputs = [to_sign_input(&script, msg, 0)];
    let tx = to_sign_tx(&inputs, 0, 0);
    let code = crate::btcraw::p2pkh_script_code(&hash160(&pk));
    let hash = tx
        .segwit_v0_sighash_any_type(0, &code, 0, hash_type as u32)
        .unwrap();
    let mut sig = key.sign_der(&hash).to_vec();
    sig.push(hash_type);
    (script, vec![sig, pk.to_vec()])
}

fn refs(w: &[Vec<u8>]) -> Vec<&[u8]> {
    w.iter().map(Vec::as_slice).collect()
}

#[test]
fn required_rules() {
    let key = wif(KEY);
    let msg = b"rules";

    // SIGHASH_ALL only
    let (script, w) = p2wpkh_witness(&key, msg, 0x01);
    assert!(verify_simple(&script, &refs(&w), msg).is_valid());
    for ht in [0x02, 0x03, 0x81] {
        let (script, w) = p2wpkh_witness(&key, msg, ht);
        assert_eq!(
            verify_simple(&script, &refs(&w), msg),
            Verification::Invalid(Error::Script(ScriptError::SigNullFail)),
            "{ht:#x}"
        );
    }

    // taproot: SIGHASH_DEFAULT and ALL only
    let tr = script_of("bc1ppv609nr0vr25u07u95waq5lucwfm6tde4nydujnu8npg4q75mr5sxq8lt3");
    let prevouts = [PrevOut {
        amount: 0,
        script: &tr,
    }];
    let inputs = [to_sign_input(&tr, msg, 0)];
    let tx = to_sign_tx(&inputs, 0, 0);
    let mid = tx.taproot_midstate(&prevouts).unwrap();
    let tap_sig = |opts: crate::btcraw::TapSighash<'_>| {
        let hash = tx.taproot_sighash(&mid, &prevouts, 0, &opts).unwrap();
        let mut sig = key.sign_taproot(&hash).unwrap().to_vec();
        if opts.hash_type != 0 {
            sig.push(opts.hash_type);
        }
        sig
    };
    for ht in [0x00, 0x01] {
        let sig = tap_sig(crate::btcraw::TapSighash::new(ht));
        assert!(verify_simple(&tr, &[&sig], msg).is_valid());
    }
    for ht in [0x02, 0x03, 0x81, 0x83] {
        let sig = tap_sig(crate::btcraw::TapSighash::new(ht));
        assert_eq!(
            verify_simple(&tr, &[&sig], msg),
            Verification::Invalid(Error::Script(ScriptError::SchnorrSigHashtype)),
            "{ht:#x}"
        );
    }
    // an annex is an upgradeable rule
    let annex = [0x50, 0x01];
    let sig = tap_sig(crate::btcraw::TapSighash::new(0).with_annex(&annex));
    assert_eq!(
        verify_simple(&tr, &[&sig, &annex], msg),
        Verification::Inconclusive
    );

    // OP_CODESEPARATOR anywhere in a P2WSH witness script, even unexecuted
    // by any signature check; the same script without it is anyone-can-spend
    for (ws, want) in [
        (&[0x51][..], true),
        (&[0xab, 0x51][..], false),
        (&[0x00, 0x63, 0xab, 0x68, 0x51][..], false),
    ] {
        let mut spk = vec![0x00, 0x20];
        spk.extend_from_slice(&sha256_once(ws));
        let got = verify_simple(&spk, &[ws], msg);
        if want {
            assert_eq!(got.is_valid(), want, "{ws:02x?}");
        } else {
            assert_eq!(
                got,
                Verification::Invalid(Error::Script(ScriptError::OpCodeSeparator))
            );
        }
    }
    // a clean stack: an extra witness element
    let mut spk = vec![0x00, 0x20];
    spk.extend_from_slice(&sha256_once(&[0x51]));
    assert_eq!(
        verify_simple(&spk, &[&[0x01], &[0x51]], msg),
        Verification::Invalid(Error::Script(ScriptError::CleanStack))
    );
    // a witness version above 1 is inconclusive
    let mut v2 = vec![0x52, 0x20];
    v2.extend_from_slice(&[7; 32]);
    assert_eq!(verify_simple(&v2, &[], msg), Verification::Inconclusive);
    // an empty witness for a P2WPKH output
    assert_eq!(
        verify_simple(&script_of(P2WPKH), &[], msg),
        Verification::Invalid(Error::Script(ScriptError::WitnessProgramMismatch))
    );
}

#[test]
fn full_shape() {
    let key = wif(KEY);
    let msg = b"shape";
    let script = script_of(P2WPKH);
    let opts = SignOptions::new()
        .with_version(2)
        .with_locktime(500)
        .with_sequence(7);
    let sig = sign_script(&key, &script, None, msg, Format::Full, &opts).unwrap();
    assert_eq!(valid(verify(P2WPKH, &sig, msg).unwrap()), (500, 7));
    let Signature::Full(tx) = decode_signature(&sig).unwrap() else {
        panic!()
    };
    assert_eq!(valid(verify_full(&script, &tx, msg)), (500, 7));

    // another version is inconclusive
    for version in [1, 3] {
        let sig = sign_full(&key, P2WPKH, msg, &opts.with_version(version)).unwrap();
        assert_eq!(verify(P2WPKH, &sig, msg), Ok(Verification::Inconclusive));
    }

    // the shape of to_sign
    let mismatch = Verification::Invalid(Error::TxMismatch);
    let mut t = tx.clone();
    t.outputs.push(t.outputs[0].clone());
    assert_eq!(verify_full(&script, &t, msg), mismatch);
    let mut t = tx.clone();
    t.outputs[0].script = vec![0x6a, 0x00];
    assert_eq!(verify_full(&script, &t, msg), mismatch);
    let mut t = tx.clone();
    t.outputs[0].amount.0 = 1;
    assert_eq!(verify_full(&script, &t, msg), mismatch);
    let mut t = tx.clone();
    t.inputs[0].vout = 1;
    assert_eq!(verify_full(&script, &t, msg), mismatch);
    let mut t = tx.clone();
    t.inputs.push(t.inputs[0].clone());
    assert_eq!(verify_full(&script, &t, msg), mismatch);
    let mut t = tx.clone();
    t.inputs.clear();
    assert_eq!(verify_full(&script, &t, msg), mismatch);
    assert_eq!(verify_full(&script, &tx, b"other"), mismatch);
    // the sequence and lock time are signed
    let mut t = tx.clone();
    t.locktime = 501;
    assert!(!verify_full(&script, &t, msg).is_valid());
}

#[test]
fn sign_every_script() {
    let key = wif(KEY);
    let pk = key.public_key();
    let comp = pk.serialize_compressed();
    let unc = pk.serialize_uncompressed();
    let msg = b"every script";

    let p2pk = |k: &[u8]| {
        let mut s = vec![k.len() as u8];
        s.extend_from_slice(k);
        s.push(0xac);
        s
    };
    let p2pkh = |k: &[u8]| {
        let mut s = vec![0x76, 0xa9, 0x14];
        s.extend_from_slice(&hash160(k));
        s.extend_from_slice(&[0x88, 0xac]);
        s
    };
    let p2sh = |s: &[u8]| {
        let mut o = vec![0xa9, 0x14];
        o.extend_from_slice(&hash160(s));
        o.push(0x87);
        o
    };
    let p2wsh = |s: &[u8]| p2wsh_script(s).to_vec();

    // (output, inner script, simple allowed)
    let mut cases: Vec<(Vec<u8>, Option<Vec<u8>>, bool)> = vec![
        (p2pkh(&comp), None, false),
        (p2pkh(&unc), None, false),
        (p2pk(&comp), None, false),
        (p2pk(&unc), None, false),
    ];
    for inner in [p2pk(&comp), p2pkh(&comp)] {
        cases.push((p2wsh(&inner), Some(inner.clone()), true));
        cases.push((p2sh(&p2wsh(&inner)), Some(inner.clone()), false));
    }
    for inner in [p2pk(&comp), p2pkh(&comp), p2pk(&unc), p2pkh(&unc)] {
        cases.push((p2sh(&inner), Some(inner), false));
    }
    for (spk, inner, simple) in &cases {
        for format in [Format::Simple, Format::Full] {
            let got = sign_script(
                &key,
                spk,
                inner.as_deref(),
                msg,
                format,
                &SignOptions::new(),
            );
            if format == Format::Simple && !simple {
                assert_eq!(got, Err(Error::UnsupportedFormat), "{spk:02x?}");
                continue;
            }
            let sig = got.unwrap();
            assert!(
                verify_script(spk, &sig, msg).unwrap().is_valid(),
                "{spk:02x?}"
            );
            assert!(!verify_script(spk, &sig, b"other").unwrap().is_valid());
        }
    }

    // no uncompressed keys in segwit scripts
    let inner = p2pk(&unc);
    assert_eq!(
        sign_script(
            &key,
            &p2wsh(&inner),
            Some(&inner),
            msg,
            Format::Simple,
            &SignOptions::new()
        ),
        Err(Error::KeyNotInvolved)
    );
    // errors
    let opts = SignOptions::new();
    let other = p2pk(
        &wif("KyrSGCFPhqZMjCe5fNTYddiLMp4tMj4gLKuJ26TsB2rvr1VJGPbt")
            .public_key()
            .serialize_compressed(),
    );
    let multisig = [0x51, 0x21, 1, 2, 0x51, 0xae];
    for (spk, inner, want) in [
        (p2wsh(&other), Some(&other[..]), Error::KeyNotInvolved),
        (p2wsh(&other), None, Error::MissingWitnessScript),
        (
            p2wsh(&other),
            Some(&multisig[..]),
            Error::WitnessScriptMismatch,
        ),
        (
            p2wsh(&multisig),
            Some(&multisig[..]),
            Error::UnsupportedScript,
        ),
        (p2sh(&other), None, Error::MissingRedeemScript),
        (
            p2sh(&other),
            Some(&multisig[..]),
            Error::RedeemScriptMismatch,
        ),
        (p2pkh(&other[1..34]), None, Error::KeyNotInvolved),
        (vec![0x51], None, Error::UnsupportedScript),
    ] {
        assert_eq!(
            sign_script(&key, &spk, inner, msg, Format::Full, &opts),
            Err(want),
            "{spk:02x?}"
        );
    }
    assert_eq!(
        sign_script(
            &key,
            &script_of(P2WPKH),
            None,
            msg,
            Format::Simple,
            &opts.with_sequence(1)
        ),
        Err(Error::InvalidTxConfig)
    );
    assert_eq!(
        sign_simple(&key, "14vV3aCHBeStb5bkenkNHbe2YAFinYdXgc", msg),
        Err(Error::UnsupportedFormat)
    );
    // the P2PKH address of the key, in the full format
    let sig = sign_full(&key, "14vV3aCHBeStb5bkenkNHbe2YAFinYdXgc", msg, &opts).unwrap();
    assert!(sig.starts_with("ful"));
    assert!(
        verify("14vV3aCHBeStb5bkenkNHbe2YAFinYdXgc", &sig, msg)
            .unwrap()
            .is_valid()
    );
}

#[test]
fn legacy_fallback_and_decoding() {
    let key = wif(KEY);
    let msg = b"legacy";
    let legacy = super::super::sign_message(&key, msg, super::super::KeyKind::P2wpkh).to_base64();
    assert_eq!(valid(verify(P2WPKH, &legacy, msg).unwrap()), (0, 0));
    assert_eq!(
        verify(P2WPKH, &legacy, b"other"),
        Ok(Verification::Invalid(Error::InvalidSignature))
    );
    assert_eq!(
        verify(
            "bc1ppv609nr0vr25u07u95waq5lucwfm6tde4nydujnu8npg4q75mr5sxq8lt3",
            &legacy,
            msg
        ),
        Ok(Verification::Invalid(Error::UnsupportedMessageAddress))
    );
    assert!(matches!(
        decode_signature(&legacy),
        Ok(Signature::Legacy(_))
    ));

    assert_eq!(
        verify(P2WPKH, "pofcHNidP8BAA==", msg),
        Err(Error::UnsupportedFormat)
    );
    assert_eq!(
        verify("not an address", "smpAA==", msg),
        Err(Error::InvalidAddress)
    );
    for (bytes, want) in [
        (&[][..], Error::UnexpectedEof),
        (&[0x01][..], Error::UnexpectedEof),
        (&[0x01, 0x02, 0xaa][..], Error::UnexpectedEof),
        (&[0x01, 0x01, 0xaa, 0x00][..], Error::TrailingData),
        (&[0xfd, 0x01, 0x00][..], Error::NonCanonical),
    ] {
        assert_eq!(decode_witness(bytes), Err(want), "{bytes:02x?}");
    }
    let w = vec![vec![], vec![1u8; 300]];
    assert_eq!(decode_witness(&encode_witness(&w)), Ok(w));
}
/// Every error vector fails: as an error, or invalid.
#[test]
fn vectors_errors() {
    for (desc, address, message, signature) in ERRORS {
        match verify(address, signature, message.as_bytes()) {
            Ok(Verification::Invalid(_)) | Err(_) => {}
            other => panic!("{desc}: {other:?}"),
        }
    }
}

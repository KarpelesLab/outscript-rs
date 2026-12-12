//! The opcodes of rusty-kaspa's `crypto/txscript/src/opcodes/mod.rs`
//! (commit `eb30fc43b56c33662c45cd3d1ee69c35fc652690`): their values, and
//! their names ([`opcode_name`]).
//!
//! `OP_DATA_1`..`OP_DATA_75` (`0x01`..`0x4b`) push that many bytes; only a
//! few of them have a constant here.

/// `OpFalse` (`0x00`).
pub const OP_FALSE: u8 = 0x00;
/// `OpData1` (`0x01`).
pub const OP_DATA_1: u8 = 0x01;
/// `OpData32` (`0x20`).
pub const OP_DATA_32: u8 = 0x20;
/// `OpData33` (`0x21`).
pub const OP_DATA_33: u8 = 0x21;
/// `OpData65` (`0x41`).
pub const OP_DATA_65: u8 = 0x41;
/// `OpData75` (`0x4b`).
pub const OP_DATA_75: u8 = 0x4b;
/// `OpPushData1` (`0x4c`).
pub const OP_PUSHDATA1: u8 = 0x4c;
/// `OpPushData2` (`0x4d`).
pub const OP_PUSHDATA2: u8 = 0x4d;
/// `OpPushData4` (`0x4e`).
pub const OP_PUSHDATA4: u8 = 0x4e;
/// `Op1Negate` (`0x4f`).
pub const OP_1NEGATE: u8 = 0x4f;
/// `OpReserved` (`0x50`).
pub const OP_RESERVED: u8 = 0x50;
/// `OpTrue` (`0x51`).
pub const OP_TRUE: u8 = 0x51;
/// `Op2` (`0x52`).
pub const OP_2: u8 = 0x52;
/// `Op3` (`0x53`).
pub const OP_3: u8 = 0x53;
/// `Op4` (`0x54`).
pub const OP_4: u8 = 0x54;
/// `Op5` (`0x55`).
pub const OP_5: u8 = 0x55;
/// `Op6` (`0x56`).
pub const OP_6: u8 = 0x56;
/// `Op7` (`0x57`).
pub const OP_7: u8 = 0x57;
/// `Op8` (`0x58`).
pub const OP_8: u8 = 0x58;
/// `Op9` (`0x59`).
pub const OP_9: u8 = 0x59;
/// `Op10` (`0x5a`).
pub const OP_10: u8 = 0x5a;
/// `Op11` (`0x5b`).
pub const OP_11: u8 = 0x5b;
/// `Op12` (`0x5c`).
pub const OP_12: u8 = 0x5c;
/// `Op13` (`0x5d`).
pub const OP_13: u8 = 0x5d;
/// `Op14` (`0x5e`).
pub const OP_14: u8 = 0x5e;
/// `Op15` (`0x5f`).
pub const OP_15: u8 = 0x5f;
/// `Op16` (`0x60`).
pub const OP_16: u8 = 0x60;
/// `OpNop` (`0x61`).
pub const OP_NOP: u8 = 0x61;
/// `OpVer` (`0x62`).
pub const OP_VER: u8 = 0x62;
/// `OpIf` (`0x63`).
pub const OP_IF: u8 = 0x63;
/// `OpNotIf` (`0x64`).
pub const OP_NOTIF: u8 = 0x64;
/// `OpVerIf` (`0x65`).
pub const OP_VERIF: u8 = 0x65;
/// `OpVerNotIf` (`0x66`).
pub const OP_VERNOTIF: u8 = 0x66;
/// `OpElse` (`0x67`).
pub const OP_ELSE: u8 = 0x67;
/// `OpEndIf` (`0x68`).
pub const OP_ENDIF: u8 = 0x68;
/// `OpVerify` (`0x69`).
pub const OP_VERIFY: u8 = 0x69;
/// `OpReturn` (`0x6a`).
pub const OP_RETURN: u8 = 0x6a;
/// `OpToAltStack` (`0x6b`).
pub const OP_TOALTSTACK: u8 = 0x6b;
/// `OpFromAltStack` (`0x6c`).
pub const OP_FROMALTSTACK: u8 = 0x6c;
/// `Op2Drop` (`0x6d`).
pub const OP_2DROP: u8 = 0x6d;
/// `Op2Dup` (`0x6e`).
pub const OP_2DUP: u8 = 0x6e;
/// `Op3Dup` (`0x6f`).
pub const OP_3DUP: u8 = 0x6f;
/// `Op2Over` (`0x70`).
pub const OP_2OVER: u8 = 0x70;
/// `Op2Rot` (`0x71`).
pub const OP_2ROT: u8 = 0x71;
/// `Op2Swap` (`0x72`).
pub const OP_2SWAP: u8 = 0x72;
/// `OpIfDup` (`0x73`).
pub const OP_IFDUP: u8 = 0x73;
/// `OpDepth` (`0x74`).
pub const OP_DEPTH: u8 = 0x74;
/// `OpDrop` (`0x75`).
pub const OP_DROP: u8 = 0x75;
/// `OpDup` (`0x76`).
pub const OP_DUP: u8 = 0x76;
/// `OpNip` (`0x77`).
pub const OP_NIP: u8 = 0x77;
/// `OpOver` (`0x78`).
pub const OP_OVER: u8 = 0x78;
/// `OpPick` (`0x79`).
pub const OP_PICK: u8 = 0x79;
/// `OpRoll` (`0x7a`).
pub const OP_ROLL: u8 = 0x7a;
/// `OpRot` (`0x7b`).
pub const OP_ROT: u8 = 0x7b;
/// `OpSwap` (`0x7c`).
pub const OP_SWAP: u8 = 0x7c;
/// `OpTuck` (`0x7d`).
pub const OP_TUCK: u8 = 0x7d;
/// `OpCat` (`0x7e`).
pub const OP_CAT: u8 = 0x7e;
/// `OpSubstr` (`0x7f`).
pub const OP_SUBSTR: u8 = 0x7f;
/// `OpLeft` (`0x80`).
pub const OP_LEFT: u8 = 0x80;
/// `OpRight` (`0x81`).
pub const OP_RIGHT: u8 = 0x81;
/// `OpSize` (`0x82`).
pub const OP_SIZE: u8 = 0x82;
/// `OpInvert` (`0x83`).
pub const OP_INVERT: u8 = 0x83;
/// `OpAnd` (`0x84`).
pub const OP_AND: u8 = 0x84;
/// `OpOr` (`0x85`).
pub const OP_OR: u8 = 0x85;
/// `OpXor` (`0x86`).
pub const OP_XOR: u8 = 0x86;
/// `OpEqual` (`0x87`).
pub const OP_EQUAL: u8 = 0x87;
/// `OpEqualVerify` (`0x88`).
pub const OP_EQUALVERIFY: u8 = 0x88;
/// `OpReserved1` (`0x89`).
pub const OP_RESERVED1: u8 = 0x89;
/// `OpReserved2` (`0x8a`).
pub const OP_RESERVED2: u8 = 0x8a;
/// `Op1Add` (`0x8b`).
pub const OP_1ADD: u8 = 0x8b;
/// `Op1Sub` (`0x8c`).
pub const OP_1SUB: u8 = 0x8c;
/// `Op2Mul` (`0x8d`).
pub const OP_2MUL: u8 = 0x8d;
/// `Op2Div` (`0x8e`).
pub const OP_2DIV: u8 = 0x8e;
/// `OpNegate` (`0x8f`).
pub const OP_NEGATE: u8 = 0x8f;
/// `OpAbs` (`0x90`).
pub const OP_ABS: u8 = 0x90;
/// `OpNot` (`0x91`).
pub const OP_NOT: u8 = 0x91;
/// `Op0NotEqual` (`0x92`).
pub const OP_0NOTEQUAL: u8 = 0x92;
/// `OpAdd` (`0x93`).
pub const OP_ADD: u8 = 0x93;
/// `OpSub` (`0x94`).
pub const OP_SUB: u8 = 0x94;
/// `OpMul` (`0x95`).
pub const OP_MUL: u8 = 0x95;
/// `OpDiv` (`0x96`).
pub const OP_DIV: u8 = 0x96;
/// `OpMod` (`0x97`).
pub const OP_MOD: u8 = 0x97;
/// `OpLShift` (`0x98`).
pub const OP_LSHIFT: u8 = 0x98;
/// `OpRShift` (`0x99`).
pub const OP_RSHIFT: u8 = 0x99;
/// `OpBoolAnd` (`0x9a`).
pub const OP_BOOLAND: u8 = 0x9a;
/// `OpBoolOr` (`0x9b`).
pub const OP_BOOLOR: u8 = 0x9b;
/// `OpNumEqual` (`0x9c`).
pub const OP_NUMEQUAL: u8 = 0x9c;
/// `OpNumEqualVerify` (`0x9d`).
pub const OP_NUMEQUALVERIFY: u8 = 0x9d;
/// `OpNumNotEqual` (`0x9e`).
pub const OP_NUMNOTEQUAL: u8 = 0x9e;
/// `OpLessThan` (`0x9f`).
pub const OP_LESSTHAN: u8 = 0x9f;
/// `OpGreaterThan` (`0xa0`).
pub const OP_GREATERTHAN: u8 = 0xa0;
/// `OpLessThanOrEqual` (`0xa1`).
pub const OP_LESSTHANOREQUAL: u8 = 0xa1;
/// `OpGreaterThanOrEqual` (`0xa2`).
pub const OP_GREATERTHANOREQUAL: u8 = 0xa2;
/// `OpMin` (`0xa3`).
pub const OP_MIN: u8 = 0xa3;
/// `OpMax` (`0xa4`).
pub const OP_MAX: u8 = 0xa4;
/// `OpWithin` (`0xa5`).
pub const OP_WITHIN: u8 = 0xa5;
/// `OpZkPrecompile` (`0xa6`).
pub const OP_ZKPRECOMPILE: u8 = 0xa6;
/// `OpBlake2bWithKey` (`0xa7`).
pub const OP_BLAKE2BWITHKEY: u8 = 0xa7;
/// `OpSHA256` (`0xa8`).
pub const OP_SHA256: u8 = 0xa8;
/// `OpCheckMultiSigECDSA` (`0xa9`).
pub const OP_CHECKMULTISIGECDSA: u8 = 0xa9;
/// `OpBlake2b` (`0xaa`).
pub const OP_BLAKE2B: u8 = 0xaa;
/// `OpCheckSigECDSA` (`0xab`).
pub const OP_CHECKSIGECDSA: u8 = 0xab;
/// `OpCheckSig` (`0xac`).
pub const OP_CHECKSIG: u8 = 0xac;
/// `OpCheckSigVerify` (`0xad`).
pub const OP_CHECKSIGVERIFY: u8 = 0xad;
/// `OpCheckMultiSig` (`0xae`).
pub const OP_CHECKMULTISIG: u8 = 0xae;
/// `OpCheckMultiSigVerify` (`0xaf`).
pub const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;
/// `OpCheckLockTimeVerify` (`0xb0`).
pub const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb0;
/// `OpCheckSequenceVerify` (`0xb1`).
pub const OP_CHECKSEQUENCEVERIFY: u8 = 0xb1;
/// `OpTxVersion` (`0xb2`).
pub const OP_TXVERSION: u8 = 0xb2;
/// `OpTxInputCount` (`0xb3`).
pub const OP_TXINPUTCOUNT: u8 = 0xb3;
/// `OpTxOutputCount` (`0xb4`).
pub const OP_TXOUTPUTCOUNT: u8 = 0xb4;
/// `OpTxLockTime` (`0xb5`).
pub const OP_TXLOCKTIME: u8 = 0xb5;
/// `OpTxSubnetId` (`0xb6`).
pub const OP_TXSUBNETID: u8 = 0xb6;
/// `OpTxGas` (`0xb7`).
pub const OP_TXGAS: u8 = 0xb7;
/// `OpTxPayloadSubstr` (`0xb8`).
pub const OP_TXPAYLOADSUBSTR: u8 = 0xb8;
/// `OpTxInputIndex` (`0xb9`).
pub const OP_TXINPUTINDEX: u8 = 0xb9;
/// `OpOutpointTxId` (`0xba`).
pub const OP_OUTPOINTTXID: u8 = 0xba;
/// `OpOutpointIndex` (`0xbb`).
pub const OP_OUTPOINTINDEX: u8 = 0xbb;
/// `OpTxInputScriptSigSubstr` (`0xbc`).
pub const OP_TXINPUTSCRIPTSIGSUBSTR: u8 = 0xbc;
/// `OpTxInputSeq` (`0xbd`).
pub const OP_TXINPUTSEQ: u8 = 0xbd;
/// `OpTxInputAmount` (`0xbe`).
pub const OP_TXINPUTAMOUNT: u8 = 0xbe;
/// `OpTxInputSpk` (`0xbf`).
pub const OP_TXINPUTSPK: u8 = 0xbf;
/// `OpTxInputDaaScore` (`0xc0`).
pub const OP_TXINPUTDAASCORE: u8 = 0xc0;
/// `OpTxInputIsCoinbase` (`0xc1`).
pub const OP_TXINPUTISCOINBASE: u8 = 0xc1;
/// `OpTxOutputAmount` (`0xc2`).
pub const OP_TXOUTPUTAMOUNT: u8 = 0xc2;
/// `OpTxOutputSpk` (`0xc3`).
pub const OP_TXOUTPUTSPK: u8 = 0xc3;
/// `OpTxPayloadLen` (`0xc4`).
pub const OP_TXPAYLOADLEN: u8 = 0xc4;
/// `OpTxInputSpkLen` (`0xc5`).
pub const OP_TXINPUTSPKLEN: u8 = 0xc5;
/// `OpTxInputSpkSubstr` (`0xc6`).
pub const OP_TXINPUTSPKSUBSTR: u8 = 0xc6;
/// `OpTxOutputSpkLen` (`0xc7`).
pub const OP_TXOUTPUTSPKLEN: u8 = 0xc7;
/// `OpTxOutputSpkSubstr` (`0xc8`).
pub const OP_TXOUTPUTSPKSUBSTR: u8 = 0xc8;
/// `OpTxInputScriptSigLen` (`0xc9`).
pub const OP_TXINPUTSCRIPTSIGLEN: u8 = 0xc9;
/// `OpAuthOutputCount` (`0xcb`).
pub const OP_AUTHOUTPUTCOUNT: u8 = 0xcb;
/// `OpAuthOutputIdx` (`0xcc`).
pub const OP_AUTHOUTPUTIDX: u8 = 0xcc;
/// `OpNum2Bin` (`0xcd`).
pub const OP_NUM2BIN: u8 = 0xcd;
/// `OpBin2Num` (`0xce`).
pub const OP_BIN2NUM: u8 = 0xce;
/// `OpInputCovenantId` (`0xcf`).
pub const OP_INPUTCOVENANTID: u8 = 0xcf;
/// `OpCovInputCount` (`0xd0`).
pub const OP_COVINPUTCOUNT: u8 = 0xd0;
/// `OpCovInputIdx` (`0xd1`).
pub const OP_COVINPUTIDX: u8 = 0xd1;
/// `OpCovOutputCount` (`0xd2`).
pub const OP_COVOUTPUTCOUNT: u8 = 0xd2;
/// `OpCovOutputIdx` (`0xd3`).
pub const OP_COVOUTPUTIDX: u8 = 0xd3;
/// `OpChainblockSeqCommit` (`0xd4`).
pub const OP_CHAINBLOCKSEQCOMMIT: u8 = 0xd4;
/// `OpOutputCovenantId` (`0xd5`).
pub const OP_OUTPUTCOVENANTID: u8 = 0xd5;
/// `OpOutputAuthorizingInput` (`0xd6`).
pub const OP_OUTPUTAUTHORIZINGINPUT: u8 = 0xd6;
/// `OpCheckSigFromStack` (`0xd7`).
pub const OP_CHECKSIGFROMSTACK: u8 = 0xd7;
/// `OpCheckSigFromStackECDSA` (`0xd8`).
pub const OP_CHECKSIGFROMSTACKECDSA: u8 = 0xd8;
/// `OpBlake3` (`0xd9`).
pub const OP_BLAKE3: u8 = 0xd9;
/// `OpBlake3WithKey` (`0xda`).
pub const OP_BLAKE3WITHKEY: u8 = 0xda;
/// `OpSmallInteger` (`0xfa`).
pub const OP_SMALLINTEGER: u8 = 0xfa;
/// `OpPubKeys` (`0xfb`).
pub const OP_PUBKEYS: u8 = 0xfb;
/// `OpPubKeyHash` (`0xfd`).
pub const OP_PUBKEYHASH: u8 = 0xfd;
/// `OpPubKey` (`0xfe`).
pub const OP_PUBKEY: u8 = 0xfe;
/// `OpInvalidOpCode` (`0xff`).
pub const OP_INVALIDOPCODE: u8 = 0xff;

/// `Op0`: [`OP_FALSE`].
pub const OP_0: u8 = OP_FALSE;
/// `Op1`: [`OP_TRUE`].
pub const OP_1: u8 = OP_TRUE;

/// The name rusty-kaspa gives an opcode (`OpCheckSig`, `OpData32`,
/// `OpUnknown219`...).
pub fn opcode_name(op: u8) -> &'static str {
    NAMES[usize::from(op)]
}

static NAMES: [&str; 256] = [
    "OpFalse",
    "OpData1",
    "OpData2",
    "OpData3",
    "OpData4",
    "OpData5",
    "OpData6",
    "OpData7",
    "OpData8",
    "OpData9",
    "OpData10",
    "OpData11",
    "OpData12",
    "OpData13",
    "OpData14",
    "OpData15",
    "OpData16",
    "OpData17",
    "OpData18",
    "OpData19",
    "OpData20",
    "OpData21",
    "OpData22",
    "OpData23",
    "OpData24",
    "OpData25",
    "OpData26",
    "OpData27",
    "OpData28",
    "OpData29",
    "OpData30",
    "OpData31",
    "OpData32",
    "OpData33",
    "OpData34",
    "OpData35",
    "OpData36",
    "OpData37",
    "OpData38",
    "OpData39",
    "OpData40",
    "OpData41",
    "OpData42",
    "OpData43",
    "OpData44",
    "OpData45",
    "OpData46",
    "OpData47",
    "OpData48",
    "OpData49",
    "OpData50",
    "OpData51",
    "OpData52",
    "OpData53",
    "OpData54",
    "OpData55",
    "OpData56",
    "OpData57",
    "OpData58",
    "OpData59",
    "OpData60",
    "OpData61",
    "OpData62",
    "OpData63",
    "OpData64",
    "OpData65",
    "OpData66",
    "OpData67",
    "OpData68",
    "OpData69",
    "OpData70",
    "OpData71",
    "OpData72",
    "OpData73",
    "OpData74",
    "OpData75",
    "OpPushData1",
    "OpPushData2",
    "OpPushData4",
    "Op1Negate",
    "OpReserved",
    "OpTrue",
    "Op2",
    "Op3",
    "Op4",
    "Op5",
    "Op6",
    "Op7",
    "Op8",
    "Op9",
    "Op10",
    "Op11",
    "Op12",
    "Op13",
    "Op14",
    "Op15",
    "Op16",
    "OpNop",
    "OpVer",
    "OpIf",
    "OpNotIf",
    "OpVerIf",
    "OpVerNotIf",
    "OpElse",
    "OpEndIf",
    "OpVerify",
    "OpReturn",
    "OpToAltStack",
    "OpFromAltStack",
    "Op2Drop",
    "Op2Dup",
    "Op3Dup",
    "Op2Over",
    "Op2Rot",
    "Op2Swap",
    "OpIfDup",
    "OpDepth",
    "OpDrop",
    "OpDup",
    "OpNip",
    "OpOver",
    "OpPick",
    "OpRoll",
    "OpRot",
    "OpSwap",
    "OpTuck",
    "OpCat",
    "OpSubstr",
    "OpLeft",
    "OpRight",
    "OpSize",
    "OpInvert",
    "OpAnd",
    "OpOr",
    "OpXor",
    "OpEqual",
    "OpEqualVerify",
    "OpReserved1",
    "OpReserved2",
    "Op1Add",
    "Op1Sub",
    "Op2Mul",
    "Op2Div",
    "OpNegate",
    "OpAbs",
    "OpNot",
    "Op0NotEqual",
    "OpAdd",
    "OpSub",
    "OpMul",
    "OpDiv",
    "OpMod",
    "OpLShift",
    "OpRShift",
    "OpBoolAnd",
    "OpBoolOr",
    "OpNumEqual",
    "OpNumEqualVerify",
    "OpNumNotEqual",
    "OpLessThan",
    "OpGreaterThan",
    "OpLessThanOrEqual",
    "OpGreaterThanOrEqual",
    "OpMin",
    "OpMax",
    "OpWithin",
    "OpZkPrecompile",
    "OpBlake2bWithKey",
    "OpSHA256",
    "OpCheckMultiSigECDSA",
    "OpBlake2b",
    "OpCheckSigECDSA",
    "OpCheckSig",
    "OpCheckSigVerify",
    "OpCheckMultiSig",
    "OpCheckMultiSigVerify",
    "OpCheckLockTimeVerify",
    "OpCheckSequenceVerify",
    "OpTxVersion",
    "OpTxInputCount",
    "OpTxOutputCount",
    "OpTxLockTime",
    "OpTxSubnetId",
    "OpTxGas",
    "OpTxPayloadSubstr",
    "OpTxInputIndex",
    "OpOutpointTxId",
    "OpOutpointIndex",
    "OpTxInputScriptSigSubstr",
    "OpTxInputSeq",
    "OpTxInputAmount",
    "OpTxInputSpk",
    "OpTxInputDaaScore",
    "OpTxInputIsCoinbase",
    "OpTxOutputAmount",
    "OpTxOutputSpk",
    "OpTxPayloadLen",
    "OpTxInputSpkLen",
    "OpTxInputSpkSubstr",
    "OpTxOutputSpkLen",
    "OpTxOutputSpkSubstr",
    "OpTxInputScriptSigLen",
    "OpUnknown202",
    "OpAuthOutputCount",
    "OpAuthOutputIdx",
    "OpNum2Bin",
    "OpBin2Num",
    "OpInputCovenantId",
    "OpCovInputCount",
    "OpCovInputIdx",
    "OpCovOutputCount",
    "OpCovOutputIdx",
    "OpChainblockSeqCommit",
    "OpOutputCovenantId",
    "OpOutputAuthorizingInput",
    "OpCheckSigFromStack",
    "OpCheckSigFromStackECDSA",
    "OpBlake3",
    "OpBlake3WithKey",
    "OpUnknown219",
    "OpUnknown220",
    "OpUnknown221",
    "OpUnknown222",
    "OpUnknown223",
    "OpUnknown224",
    "OpUnknown225",
    "OpUnknown226",
    "OpUnknown227",
    "OpUnknown228",
    "OpUnknown229",
    "OpUnknown230",
    "OpUnknown231",
    "OpUnknown232",
    "OpUnknown233",
    "OpUnknown234",
    "OpUnknown235",
    "OpUnknown236",
    "OpUnknown237",
    "OpUnknown238",
    "OpUnknown239",
    "OpUnknown240",
    "OpUnknown241",
    "OpUnknown242",
    "OpUnknown243",
    "OpUnknown244",
    "OpUnknown245",
    "OpUnknown246",
    "OpUnknown247",
    "OpUnknown248",
    "OpUnknown249",
    "OpSmallInteger",
    "OpPubKeys",
    "OpUnknown252",
    "OpPubKeyHash",
    "OpPubKey",
    "OpInvalidOpCode",
];

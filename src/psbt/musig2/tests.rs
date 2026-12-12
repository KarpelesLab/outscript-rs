//! BIP-373 test vectors: the "Test Vectors" section of bip-0373.mediawiki in
//! bitcoin/bips at commit c1adae92e056679a24d0849d46a9909e5f3cbf93, extracted
//! (case names and hex, unmodified) into `testdata/bip373_vectors.json`. The
//! participants' testnet WIF keys are listed in the same section.
//!
//! The tests use the slice API, so they also run without `alloc`; the
//! `*_to_vec` forms are exercised in `alloc_forms`.

use super::*;
use crate::base58;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../testdata/bip373_vectors.json")).unwrap()
}

fn case(kind: &str, i: usize) -> (String, Vec<u8>) {
    let v = vectors();
    let c = &v[kind][i];
    (
        c["case"].as_str().unwrap().to_string(),
        hex::decode(c["hex"].as_str().unwrap()).unwrap(),
    )
}

/// The three participants of every BIP-373 vector, in the vector's order.
const WIFS: [&str; 3] = [
    "cStJABmHavSe7SFH2f7caQUgx3TUyXum8wtcxFyKyYP8LEqnMiEh",
    "cRWjhuCcHgLLPVPNav8uX8xgGjHfcPjVvmWznGLz7CSKbGzmfvRQ",
    "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87KcLPVfXz",
];
const PARTICIPANTS: [&str; 3] = [
    "02346B99593357107C9D3459E9DEBA8D3EAF44E6636C85C7F853EB90BA52E8CD00",
    "024fafd65f8169186fc2bfdb2233c77e630d10be280a24c7165c09a27611775c2c",
    "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
];
const AGGREGATE: &str = "030b58e337aa4d3852a8c29387c42408d8cfbe3a613a5e397e0a9f01a5fb7107d4";

fn wif(s: &str) -> SecpPrivateKey {
    let mut buf = [0u8; 38];
    assert_eq!(base58::decode_to_slice(s, &mut buf), Ok(38));
    assert_eq!((buf[0], buf[33]), (0xef, 0x01));
    assert_eq!(buf[34..], crate::hash::dsha256(&buf[..34])[..4]);
    SecpPrivateKey::from_bytes(buf[1..33].try_into().unwrap()).unwrap()
}

fn participants() -> [[u8; 33]; 3] {
    PARTICIPANTS.map(|p| hex::decode(p).unwrap().try_into().unwrap())
}

/// The spending cases come in threes: participant keys only, then with all
/// public nonces, then with all partial signatures.
const SPEND_CASES: [usize; 4] = [0, 3, 6, 9];

#[test]
fn vector_keys_match() {
    for (w, p) in WIFS.iter().zip(participants()) {
        assert_eq!(wif(w).public_key().serialize_compressed(), p);
    }
    let agg = KeyAggContext::new(&participants()).unwrap();
    assert_eq!(hex::encode(agg.plain_pubkey()), AGGREGATE);
}

#[test]
fn valid_vectors_parse_and_roundtrip() {
    let v = vectors();
    let n = v["valid"].as_array().unwrap().len();
    assert_eq!(n, 14);
    for i in 0..n {
        let (name, bytes) = case("valid", i);
        let psbt = Psbt::parse(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        // rewriting the PSBT (here, combining it with itself) keeps it byte
        // for byte
        let mut out = vec![0u8; bytes.len() * 2];
        let len = psbt.combine_to_slice(&psbt, &mut out).unwrap();
        assert_eq!(out[..len], bytes[..], "{name}");
        for inp in psbt.inputs() {
            for p in inp.musig2_participants() {
                assert_eq!(hex::encode(p.aggregate), AGGREGATE, "{name}");
                assert_eq!(p.pubkeys, participants(), "{name}");
            }
        }
        for out in psbt.outputs() {
            for p in out.musig2_participants() {
                assert_eq!(hex::encode(p.aggregate), AGGREGATE, "{name}");
            }
        }
    }
}

#[test]
fn invalid_vectors_are_rejected() {
    let v = vectors();
    let n = v["invalid"].as_array().unwrap().len();
    assert_eq!(n, 10);
    for i in 0..n {
        let (name, bytes) = case("invalid", i);
        assert!(
            matches!(
                Psbt::parse(&bytes),
                Err(Error::InvalidRecordKey | Error::InvalidRecordValue)
            ),
            "{name}"
        );
    }
}

/// Session discovery finds the one session of each spending case, whose
/// signing key, leaf hash and tweaks agree with the nonces and partial
/// signatures Bitcoin Core wrote; those partial signatures verify, and
/// aggregate into the vector's final signature.
#[test]
fn vector_partial_signatures_verify_and_aggregate() {
    for first in SPEND_CASES {
        let (name, bytes) = case("valid", first + 2);
        let psbt = Psbt::parse(&bytes).unwrap();
        let sessions: Vec<_> = psbt.musig2_sessions(0).unwrap().collect();
        assert_eq!(sessions.len(), 1, "{name}");
        let s = &sessions[0];
        assert_eq!(hex::encode(s.aggregate), AGGREGATE);
        let inp = psbt.input(0).unwrap();
        assert_eq!(inp.musig2_pub_nonces().count(), 3);
        assert_eq!(inp.musig2_partial_sigs().count(), 3);
        for c in inp.musig2_partial_sigs() {
            assert_eq!(
                (c.signing_key, c.leaf_hash),
                (s.signing_key, s.leaf_hash),
                "{name}"
            );
        }
        let sig = psbt
            .musig2_aggregate(0, s)
            .unwrap()
            .unwrap_or_else(|| panic!("{name}"));
        // where the vector already holds the aggregated signature, it is the
        // same; otherwise it verifies (checked by `musig2_aggregate`)
        let existing = match s.leaf_hash {
            None => inp.tap_key_sig(),
            Some(h) => inp.tap_script_sig(&s.signing_key[1..].try_into().unwrap(), &h),
        };
        if let Some(e) = existing {
            assert_eq!(e, &sig[..], "{name}");
            // and removing it, then aggregating, gives the vector back
            let key = match s.leaf_hash {
                None => vec![input::TAP_KEY_SIG as u8],
                Some(h) => [&[input::TAP_SCRIPT_SIG as u8][..], &s.signing_key[1..], &h].concat(),
            };
            let mut tmp = vec![0u8; bytes.len()];
            let n = psbt.remove_input_record(0, &key, &mut tmp).unwrap();
            let stripped = Psbt::parse(&tmp[..n]).unwrap();
            let mut buf = vec![0u8; stripped.musig2_aggregate_len_bound()];
            let (len, added) = stripped.musig2_aggregate_to_slice(&mut buf).unwrap();
            assert_eq!(added, 1, "{name}");
            assert_eq!(buf[..len], bytes[..], "{name}");
        } else {
            assert_eq!(first, 0, "{name}");
        }
    }
}

/// The signer role, from the "participant keys only" PSBT of each spending
/// case: three rounds with the vectors' keys (fresh nonces), then
/// aggregation and finalization.
#[test]
fn sign_from_participant_keys() {
    let keys = WIFS.map(wif);
    for first in SPEND_CASES {
        let (name, bytes) = case("valid", first);
        let start = Psbt::parse(&bytes).unwrap();
        let session = start.musig2_sessions(0).unwrap().next().unwrap();
        // the signing key is the one Bitcoin Core used in the next vector
        let (_, with_nonces) = case("valid", first + 1);
        let with_nonces = Psbt::parse(&with_nonces).unwrap();
        for c in with_nonces.input(0).unwrap().musig2_pub_nonces() {
            assert_eq!(
                (c.signing_key, c.leaf_hash),
                (session.signing_key, session.leaf_hash),
                "{name}"
            );
        }

        let mut cur = bytes.clone();
        let mut secnonces = Vec::new();
        for (i, k) in keys.iter().enumerate() {
            let psbt = Psbt::parse(&cur).unwrap();
            let rand = [i as u8 + 0x40; 32];
            let mut next = vec![0u8; psbt.len() + 180];
            let (n, sec) = psbt
                .add_musig2_nonce(0, &session, k, &rand, &mut next)
                .unwrap();
            next.truncate(n);
            cur = next;
            secnonces.push(sec);
        }
        // not every partial signature yet: nothing to aggregate
        assert_eq!(
            Psbt::parse(&cur).unwrap().musig2_aggregate(0, &session),
            Ok(None)
        );
        for (k, sec) in keys.iter().zip(secnonces) {
            let psbt = Psbt::parse(&cur).unwrap();
            let mut next = vec![0u8; psbt.len() + 150];
            let n = psbt
                .add_musig2_partial_sig(0, &session, k, sec, &mut next)
                .unwrap();
            next.truncate(n);
            cur = next;
        }
        let psbt = Psbt::parse(&cur).unwrap();
        let mut signed = vec![0u8; psbt.musig2_aggregate_len_bound()];
        let (n, added) = psbt.musig2_aggregate_to_slice(&mut signed).unwrap();
        assert_eq!(added, 1, "{name}");
        // aggregating again adds nothing
        let signed = Psbt::parse(&signed[..n]).unwrap();
        let mut again = vec![0u8; signed.musig2_aggregate_len_bound()];
        assert_eq!(signed.musig2_aggregate_to_slice(&mut again).unwrap().1, 0);
        let mut fin = vec![0u8; signed.len() + 200];
        let (n, _) = signed.finalize_to_slice(&mut fin).unwrap();
        assert!(Psbt::parse(&fin[..n]).unwrap().is_finalized(), "{name}");
    }
}

#[test]
fn signer_errors() {
    let keys = WIFS.map(wif);
    // the internal-key case, with every public nonce
    let (_, bytes) = case("valid", 4);
    let psbt = Psbt::parse(&bytes).unwrap();
    let session = psbt.musig2_sessions(0).unwrap().next().unwrap();
    // a stranger is not a participant
    let stranger = SecpPrivateKey::from_bytes(&[7; 32]).unwrap();
    let mut buf = vec![0u8; bytes.len() + 200];
    assert_eq!(
        psbt.add_musig2_nonce(0, &session, &stranger, &[1; 32], &mut buf)
            .unwrap_err(),
        Error::KeyNotInvolved
    );
    // a nonce generated for another participant's key is refused
    let (sec, _) = crate::musig2::nonce_gen(
        &[3; 32],
        None,
        &keys[1].public_key().serialize_compressed(),
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        psbt.add_musig2_partial_sig(0, &session, &keys[0], sec, &mut buf)
            .unwrap_err(),
        Error::Musig2(musig2::Error::NonceMismatch)
    );
    // so is a nonce of the right key that is not the one in the PSBT
    let (sec, _) = crate::musig2::nonce_gen(
        &[4; 32],
        None,
        &keys[0].public_key().serialize_compressed(),
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        psbt.add_musig2_partial_sig(0, &session, &keys[0], sec, &mut buf)
            .unwrap_err(),
        Error::Musig2(musig2::Error::NonceMismatch)
    );

    // without the third nonce, signing fails naming the participant
    let (_, sec) = psbt
        .add_musig2_nonce(0, &session, &keys[0], &[5; 32], &mut buf)
        .unwrap();
    let mut tmp = vec![0u8; bytes.len()];
    let key = session.record_key(input::MUSIG2_PUB_NONCE, &participants()[2]);
    let n = psbt.remove_input_record(0, &key, &mut tmp).unwrap();
    let missing = Psbt::parse(&tmp[..n]).unwrap();
    assert_eq!(
        missing
            .add_musig2_partial_sig(0, &session, &keys[0], sec, &mut buf)
            .unwrap_err(),
        Error::Musig2(musig2::Error::MissingNonce(2))
    );

    // a corrupted partial signature is blamed on its participant
    let (_, bytes) = case("valid", 5);
    let psbt = Psbt::parse(&bytes).unwrap();
    let session = psbt.musig2_sessions(0).unwrap().next().unwrap();
    let mut bad = psbt
        .input(0)
        .unwrap()
        .musig2_partial_sigs()
        .find(|c| c.participant == participants()[1])
        .unwrap()
        .value;
    bad[31] ^= 1;
    let mut tmp = vec![0u8; bytes.len() + 200];
    let n = psbt
        .set_musig2_partial_sig(0, &session, &participants()[1], &bad, &mut tmp)
        .unwrap();
    let corrupted = Psbt::parse(&tmp[..n]).unwrap();
    assert_eq!(
        corrupted.musig2_aggregate(0, &session).unwrap_err(),
        Error::Musig2(musig2::Error::InvalidPartialSig(1))
    );
}

/// The updater writes `PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS` and
/// `PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS` as the vectors have them.
#[test]
fn updater_writes_participants() {
    for (i, at_output) in [(0, false), (12, true)] {
        let (name, bytes) = case("valid", i);
        let psbt = Psbt::parse(&bytes).unwrap();
        let agg: [u8; 33] = hex::decode(AGGREGATE).unwrap().try_into().unwrap();
        let mut tmp = vec![0u8; bytes.len()];
        let n = if at_output {
            let key = [&[output::MUSIG2_PARTICIPANT_PUBKEYS as u8][..], &agg].concat();
            psbt.remove_output_record(0, &key, &mut tmp).unwrap()
        } else {
            let key = [&[input::MUSIG2_PARTICIPANT_PUBKEYS as u8][..], &agg].concat();
            psbt.remove_input_record(0, &key, &mut tmp).unwrap()
        };
        assert!(n < bytes.len(), "{name}");
        let stripped = Psbt::parse(&tmp[..n]).unwrap();
        let mut again = vec![0u8; stripped.len() + 33 * 3 + 45];
        let (n, got) = if at_output {
            stripped.add_output_musig2_participants(0, &participants(), &mut again)
        } else {
            stripped.add_input_musig2_participants(0, &participants(), &mut again)
        }
        .unwrap();
        assert_eq!(got, agg);
        assert_eq!(again[..n], bytes[..], "{name}");
    }
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_forms() {
    let keys = WIFS.map(wif);
    let (_, bytes) = case("valid", 3);
    let psbt = Psbt::parse(&bytes).unwrap();
    let session = psbt.musig2_sessions(0).unwrap().next().unwrap();
    let mut cur = bytes.clone();
    let mut secs = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        let (next, sec) = Psbt::parse(&cur)
            .unwrap()
            .add_musig2_nonce_to_vec(0, &session, k, &[i as u8 + 1; 32])
            .unwrap();
        cur = next;
        secs.push(sec);
    }
    for (k, sec) in keys.iter().zip(secs) {
        cur = Psbt::parse(&cur)
            .unwrap()
            .add_musig2_partial_sig_to_vec(0, &session, k, sec)
            .unwrap();
    }
    let (signed, added) = Psbt::parse(&cur)
        .unwrap()
        .musig2_aggregate_to_vec()
        .unwrap();
    assert_eq!(added, 1);
    assert!(
        Psbt::parse(&signed)
            .unwrap()
            .input(0)
            .unwrap()
            .tap_key_sig()
            .is_some()
    );
    let (with, agg) = Psbt::parse(&bytes)
        .unwrap()
        .add_output_musig2_participants_to_vec(0, &participants())
        .unwrap();
    assert_eq!(hex::encode(agg), AGGREGATE);
    let parsed = Psbt::parse(&with).unwrap();
    assert_eq!(parsed.output(0).unwrap().musig2_participants().count(), 1);
    // the input already has the record: adding it again changes nothing
    let (again, _) = parsed
        .add_input_musig2_participants_to_vec(0, &participants())
        .unwrap();
    assert_eq!(again, with);
}

/// An external MuSig2 signer for the tests: its secret nonces stay in it.
struct TestSigner {
    secret: [u8; 32],
    counter: u8,
    nonces: Vec<([u8; 66], musig2::SecNonce)>,
    /// Corrupt the partial signatures it returns.
    corrupt: bool,
}

impl TestSigner {
    fn new(k: &SecpPrivateKey) -> TestSigner {
        TestSigner {
            secret: *k.secret_bytes(),
            counter: 0,
            nonces: Vec::new(),
            corrupt: false,
        }
    }
}

impl Musig2Signer for TestSigner {
    fn musig2_public_key(&self) -> [u8; 33] {
        musig2::individual_pubkey(&self.secret).unwrap()
    }

    fn musig2_nonce(
        &mut self,
        session: &Musig2Session<'_>,
        sighash: &[u8; 32],
    ) -> Result<[u8; 66], SignerError> {
        self.counter += 1;
        let mut rand = [self.counter; 32];
        rand[0] = self.secret[0];
        let (sec, pubnonce) = musig2::nonce_gen(
            &rand,
            Some(&self.secret),
            &self.musig2_public_key(),
            Some(&session.key_agg().xonly_pubkey()),
            Some(sighash),
            None,
        )
        .map_err(|_| SignerError)?;
        self.nonces.push((pubnonce, sec));
        Ok(pubnonce)
    }

    fn musig2_sign(
        &mut self,
        session: &Musig2Session<'_>,
        sighash: &[u8; 32],
        pubnonce: &[u8; 66],
        aggnonce: &[u8; 66],
    ) -> Result<[u8; 32], SignerError> {
        let i = self
            .nonces
            .iter()
            .position(|(p, _)| p == pubnonce)
            .ok_or(SignerError)?;
        let (_, sec) = self.nonces.swap_remove(i);
        let ctx = SessionContext::with_key_agg(
            aggnonce,
            session.participants,
            session.key_agg(),
            sighash,
        )
        .map_err(|_| SignerError)?;
        let mut psig = ctx.sign(sec, &self.secret).map_err(|_| SignerError)?;
        if self.corrupt {
            psig[31] ^= 1;
        }
        Ok(psig)
    }
}

fn sign_all(cur: &[u8], signer: &mut TestSigner) -> (Vec<u8>, usize) {
    let psbt = Psbt::parse(cur).unwrap();
    let mut out = vec![0u8; psbt.musig2_sign_len_bound()];
    let (n, count) = psbt.musig2_sign_to_slice(signer, &mut out).unwrap();
    out.truncate(n);
    (out, count)
}

/// External signers run both rounds through `musig2_sign_to_slice`, and the
/// finalizer aggregates the partial signatures itself.
#[test]
fn external_signers_and_finalizer_aggregation() {
    for first in SPEND_CASES {
        let (name, bytes) = case("valid", first);
        let mut signers = WIFS.map(|w| TestSigner::new(&wif(w)));
        // round 1: a nonce from each
        let mut cur = bytes.clone();
        for s in signers.iter_mut() {
            let (next, count) = sign_all(&cur, s);
            assert_eq!(count, 1, "{name}");
            cur = next;
        }
        // again: the signer already has its nonce, and others' are in, so
        // this is round 2 for each
        for s in signers.iter_mut() {
            let (next, count) = sign_all(&cur, s);
            assert_eq!(count, 1, "{name}");
            cur = next;
            assert!(s.nonces.is_empty());
        }
        // nothing left to do
        assert_eq!(sign_all(&cur, &mut signers[0]).1, 0);
        // the finalizer aggregates without musig2_aggregate_to_slice
        let psbt = Psbt::parse(&cur).unwrap();
        let inp = psbt.input(0).unwrap();
        assert!(inp.tap_key_sig().is_none() && inp.tap_script_sigs().next().is_none());
        let mut fin = vec![0u8; psbt.finalized_len().unwrap()];
        let (n, count) = psbt.finalize_to_slice(&mut fin).unwrap();
        assert_eq!((n, count), (fin.len(), 1), "{name}");
        assert!(Psbt::parse(&fin).unwrap().is_finalized(), "{name}");
    }
}

/// The finalizer aggregates the partial signatures of the BIP-373 vectors
/// ("with all partial signatures") as musig2_aggregate_to_slice does.
#[test]
fn finalizer_aggregates_vector_partial_signatures() {
    for first in SPEND_CASES {
        let (name, bytes) = case("valid", first + 2);
        let psbt = Psbt::parse(&bytes).unwrap();
        let mut direct = vec![0u8; psbt.finalized_len().unwrap()];
        let (_, count) = psbt.finalize_to_slice(&mut direct).unwrap();
        assert_eq!(count, 1, "{name}");
        let mut agg = vec![0u8; psbt.musig2_aggregate_len_bound()];
        let (n, _) = psbt.musig2_aggregate_to_slice(&mut agg).unwrap();
        let agg = Psbt::parse(&agg[..n]).unwrap();
        let mut two_step = vec![0u8; agg.finalized_len().unwrap()];
        agg.finalize_to_slice(&mut two_step).unwrap();
        assert_eq!(
            Psbt::parse(&direct)
                .unwrap()
                .input(0)
                .unwrap()
                .final_script_witness(),
            Psbt::parse(&two_step)
                .unwrap()
                .input(0)
                .unwrap()
                .final_script_witness(),
            "{name}"
        );
    }
}

#[test]
fn external_signer_errors() {
    let (_, bytes) = case("valid", 0);
    let psbt = Psbt::parse(&bytes).unwrap();
    let session = psbt.musig2_sessions(0).unwrap().next().unwrap();
    let mut out = vec![0u8; psbt.len() + 180];
    // not a participant
    let mut outsider = TestSigner::new(&SecpPrivateKey::from_bytes(&[7; 32]).unwrap());
    assert_eq!(
        psbt.add_musig2_nonce_from(0, &session, &mut outsider, &mut out),
        Err(Error::KeyNotInvolved)
    );
    assert_eq!(sign_all(&bytes, &mut outsider).1, 0);
    // round 2 before every nonce is in
    let mut s0 = TestSigner::new(&wif(WIFS[0]));
    let n = psbt
        .add_musig2_nonce_from(0, &session, &mut s0, &mut out)
        .unwrap();
    let with_one = out[..n].to_vec();
    let p1 = Psbt::parse(&with_one).unwrap();
    let mut out2 = vec![0u8; p1.len() + 150];
    assert_eq!(
        p1.add_musig2_partial_sig_from(0, &session, &mut s0, &mut out2),
        Err(musig2::Error::MissingNonce(1).into())
    );
    // the other nonces, then a corrupt partial signature is refused
    let mut cur = with_one;
    let mut s1 = TestSigner::new(&wif(WIFS[1]));
    let mut s2 = TestSigner::new(&wif(WIFS[2]));
    for s in [&mut s1, &mut s2] {
        cur = sign_all(&cur, s).0;
    }
    let p = Psbt::parse(&cur).unwrap();
    let mut out3 = vec![0u8; p.len() + 150];
    s1.corrupt = true;
    assert_eq!(
        p.add_musig2_partial_sig_from(0, &session, &mut s1, &mut out3),
        Err(musig2::Error::InvalidPartialSig(1).into())
    );
    // a signer that lost its nonce fails
    assert_eq!(
        p.add_musig2_partial_sig_from(0, &session, &mut s1, &mut out3),
        Err(Error::Signer)
    );
    let mut out4 = vec![0u8; p.musig2_sign_len_bound()];
    assert_eq!(
        p.musig2_sign_to_slice(&mut s1, &mut out4),
        Err(Error::Signer)
    );
    // the honest ones sign through the per-session call
    let n = p
        .add_musig2_partial_sig_from(0, &session, &mut s0, &mut out3)
        .unwrap();
    assert!(
        Psbt::parse(&out3[..n])
            .unwrap()
            .input(0)
            .unwrap()
            .musig2_partial_sigs()
            .count()
            == 1
    );
}

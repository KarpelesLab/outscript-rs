//! Merlin transcripts (STROBE-128 over keccak-f\[1600\]), as schnorrkel
//! uses them for sr25519 signatures and key derivation.
//!
//! This follows the reference `merlin` crate: its minimal STROBE-128 (only
//! the `meta-AD`, `AD`, `PRF` and `KEY` operations), the transcript framing
//! (`dom-sep`, labels with little-endian 32-bit lengths) and the transcript
//! RNG used to derive signing nonces from witnesses.

use crate::crypto::Zeroize;

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation offsets of the rho step, in pi-step order.
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
/// The lane visiting order of the combined rho and pi steps.
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// keccak-f\[1600\] over 25 lanes (FIPS 202, 24 rounds).
fn keccak_f1600(a: &mut [u64; 25]) {
    for rc in RC {
        // theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // rho and pi
        let mut last = a[1];
        for i in 0..24 {
            let j = PI[i];
            let t = a[j];
            a[j] = last.rotate_left(RHO[i]);
            last = t;
        }
        // chi
        for y in 0..5 {
            let row = [
                a[5 * y],
                a[5 * y + 1],
                a[5 * y + 2],
                a[5 * y + 3],
                a[5 * y + 4],
            ];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        // iota
        a[0] ^= rc;
    }
}

/// keccak-f\[1600\] over the 200-byte state, lanes little-endian.
fn permute(state: &mut [u8; 200]) {
    let mut lanes = [0u64; 25];
    for (lane, chunk) in lanes.iter_mut().zip(state.as_chunks::<8>().0) {
        *lane = u64::from_le_bytes(*chunk);
    }
    keccak_f1600(&mut lanes);
    for (lane, chunk) in lanes.iter().zip(state.as_chunks_mut::<8>().0) {
        chunk.copy_from_slice(&lane.to_le_bytes());
    }
    lanes.zeroize();
}

const STROBE_R: u8 = 166;
const FLAG_I: u8 = 1;
const FLAG_A: u8 = 1 << 1;
const FLAG_C: u8 = 1 << 2;
const FLAG_M: u8 = 1 << 4;
const FLAG_K: u8 = 1 << 5;

/// STROBE-128, reduced to what Merlin needs.
#[derive(Clone)]
struct Strobe128 {
    state: [u8; 200],
    pos: u8,
    pos_begin: u8,
    cur_flags: u8,
}

impl Drop for Strobe128 {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

impl Strobe128 {
    fn new(protocol_label: &[u8]) -> Self {
        let mut state = [0u8; 200];
        state[0..6].copy_from_slice(&[1, STROBE_R + 2, 1, 0, 1, 96]);
        state[6..18].copy_from_slice(b"STROBEv1.0.2");
        permute(&mut state);
        let mut s = Strobe128 {
            state,
            pos: 0,
            pos_begin: 0,
            cur_flags: 0,
        };
        s.meta_ad(protocol_label, false);
        s
    }

    fn meta_ad(&mut self, data: &[u8], more: bool) {
        self.begin_op(FLAG_M | FLAG_A, more);
        self.absorb(data);
    }

    fn ad(&mut self, data: &[u8], more: bool) {
        self.begin_op(FLAG_A, more);
        self.absorb(data);
    }

    fn prf(&mut self, data: &mut [u8], more: bool) {
        self.begin_op(FLAG_I | FLAG_A | FLAG_C, more);
        self.squeeze(data);
    }

    fn key(&mut self, data: &[u8], more: bool) {
        self.begin_op(FLAG_A | FLAG_C, more);
        self.overwrite(data);
    }

    fn run_f(&mut self) {
        self.state[usize::from(self.pos)] ^= self.pos_begin;
        self.state[usize::from(self.pos) + 1] ^= 0x04;
        self.state[usize::from(STROBE_R) + 1] ^= 0x80;
        permute(&mut self.state);
        self.pos = 0;
        self.pos_begin = 0;
    }

    fn absorb(&mut self, data: &[u8]) {
        for b in data {
            self.state[usize::from(self.pos)] ^= b;
            self.pos += 1;
            if self.pos == STROBE_R {
                self.run_f();
            }
        }
    }

    fn overwrite(&mut self, data: &[u8]) {
        for b in data {
            self.state[usize::from(self.pos)] = *b;
            self.pos += 1;
            if self.pos == STROBE_R {
                self.run_f();
            }
        }
    }

    fn squeeze(&mut self, data: &mut [u8]) {
        for b in data {
            *b = self.state[usize::from(self.pos)];
            self.state[usize::from(self.pos)] = 0;
            self.pos += 1;
            if self.pos == STROBE_R {
                self.run_f();
            }
        }
    }

    fn begin_op(&mut self, flags: u8, more: bool) {
        if more {
            debug_assert_eq!(self.cur_flags, flags);
            return;
        }
        let old_begin = self.pos_begin;
        self.pos_begin = self.pos + 1;
        self.cur_flags = flags;
        self.absorb(&[old_begin, flags]);
        if flags & (FLAG_C | FLAG_K) != 0 && self.pos != 0 {
            self.run_f();
        }
    }
}

fn len_u32(len: usize) -> [u8; 4] {
    u32::try_from(len)
        .expect("Merlin messages are under 4 GiB")
        .to_le_bytes()
}

/// A Merlin transcript.
#[derive(Clone)]
pub(crate) struct Transcript {
    strobe: Strobe128,
}

impl Transcript {
    /// A transcript for the protocol `label`.
    pub(crate) fn new(label: &[u8]) -> Self {
        let mut t = Transcript {
            strobe: Strobe128::new(b"Merlin v1.0"),
        };
        t.append_message(b"dom-sep", label);
        t
    }

    /// Appends a labelled message.
    pub(crate) fn append_message(&mut self, label: &[u8], message: &[u8]) {
        self.strobe.meta_ad(label, false);
        self.strobe.meta_ad(&len_u32(message.len()), true);
        self.strobe.ad(message, false);
    }

    /// Fills `dest` with labelled challenge bytes.
    pub(crate) fn challenge_bytes(&mut self, label: &[u8], dest: &mut [u8]) {
        self.strobe.meta_ad(label, false);
        self.strobe.meta_ad(&len_u32(dest.len()), true);
        self.strobe.prf(dest, false);
    }

    /// Fills `dest` from the transcript RNG: the transcript so far rekeyed
    /// with each of `witnesses` under `label`, then with the 32 bytes of
    /// `rng` (`TranscriptRngBuilder::finalize`), then read once.
    pub(crate) fn witness_bytes(
        &self,
        label: &[u8],
        dest: &mut [u8],
        witnesses: &[&[u8]],
        rng: &[u8; 32],
    ) {
        let mut s = self.strobe.clone();
        for w in witnesses {
            s.meta_ad(label, false);
            s.meta_ad(&len_u32(w.len()), true);
            s.key(w, false);
        }
        s.meta_ad(b"rng", false);
        s.key(rng, false);
        s.meta_ad(&len_u32(dest.len()), false);
        s.prf(dest, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // gtank/merlin merlin_test.go (TestSimpleTranscript, TestComplexTranscript),
    // commit 8318aed1a79f2b4c16cf2d7c2f09d991ec0731d1; the values the
    // reference `merlin` crate prints with its `debug-transcript` feature.
    #[test]
    fn simple_transcript() {
        let mut t = Transcript::new(b"test protocol");
        t.append_message(b"some label", b"some data");
        let mut c = [0u8; 32];
        t.challenge_bytes(b"challenge", &mut c);
        assert_eq!(
            hex::encode(c),
            "d5a21972d0d5fe320c0d263fac7fffb8145aa640af6e9bca177c03c7efcf0615"
        );
    }

    #[test]
    fn complex_transcript() {
        let mut t = Transcript::new(b"test protocol");
        t.append_message(b"step1", b"some data");
        let data = [99u8; 1024];
        let mut c = [0u8; 32];
        for _ in 0..32 {
            t.challenge_bytes(b"challenge", &mut c);
            t.append_message(b"bigdata", &data);
            t.append_message(b"challengedata", &c);
        }
        assert_eq!(
            hex::encode(c),
            "a8c933f54fae76e3f9bea93648c1308e7dfa2152dd51674ff3ca438351cf003c"
        );
    }
}

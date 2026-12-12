//! zkLogin: account addresses from OpenID claims, and the verification of
//! zkLogin signatures (a Groth16 proof that an OpenID provider signed a
//! token committing to an ephemeral key, and that key's signature).
//!
//! As MystenLabs/fastcrypto defines it at commit
//! `a7e883038d2d92f0aacb49cff33f3cd140cd6e85` (`fastcrypto-zkp/src/bn254/`
//! `zk_login.rs`, `zk_login_api.rs` and `utils.rs`) and sui-types at
//! `f372accfe1522f463d66a76d0bceb1cbcdb951a2`
//! (`crates/sui-types/src/zk_login_authenticator.rs`):
//!
//! - The address seed is `poseidon(H(name, 32), H(value, 115), H(aud,
//!   145), poseidon(salt))`, where `H(s, n)` pads the ASCII string `s`
//!   with zeros to `n` bytes, packs it into 31-byte big-endian field
//!   elements (the first one shorter) and hashes them with Poseidon
//!   ([`address_seed`]); the address is that of the
//!   [`ZkLoginPublicIdentifier`] of the issuer and seed.
//! - The proof's one public input is the Poseidon hash of the ephemeral
//!   key (`flag || key`, split into its leading bytes and its last 16),
//!   the address seed, the max epoch, `H(iss_base64, 224)`, the
//!   base64 offset of the `iss` claim, `H(header_base64, 248)` and the
//!   provider key's modulus packed the same way from 2048 bits
//!   ([`ZkLoginAuthenticator::public_inputs_hash`]), checked against the
//!   circuit's verifying key: [`ZkLoginEnv::Prod`] (the ceremony key Sui
//!   mainnet and testnet use) or [`ZkLoginEnv::Test`] (the prover-dev key).
//!   This is the v1 circuit; fastcrypto's v2 circuit has no production key
//!   yet and is not supported.
//! - The provider key is caller input: an [`RsaJwk`] found by issuer and
//!   the token header's `kid` (the chain takes them from its JWK set).
//!   The max epoch is not checked against the current epoch here.

use purecrypto::bn254::Fr;

use super::multisig::{ZkLoginAuthenticator, ZkLoginPublicIdentifier, json_string};
use super::{Address, Signature};
pub use crate::Error;
use crate::prelude::*;
pub use crate::zkp::RsaJwk;
use crate::zkp::groth16::{self, Proof, VerifyingKey};
use crate::zkp::{decimal_to_be32, fr_from_decimal, fr_to_decimal, poseidon::poseidon_tree};

/// The width of the field elements strings are packed into, in bytes.
const PACK_BYTES: usize = 31;
/// The most claim-name bytes the circuit takes.
pub const MAX_KEY_CLAIM_NAME_LEN: usize = 32;
/// The most claim-value bytes the circuit takes.
pub const MAX_KEY_CLAIM_VALUE_LEN: usize = 115;
/// The most `aud` bytes the circuit takes.
pub const MAX_AUD_VALUE_LEN: usize = 145;
/// The most bytes of the base64 `iss` piece (v1 circuit).
pub const MAX_ISS_BASE64_LEN: usize = 224;
/// The most bytes of the base64 JWT header (v1 circuit).
pub const MAX_HEADER_BASE64_LEN: usize = 248;
/// The largest RSA modulus the circuit takes, in bytes (v1 circuit).
pub const MAX_RSA_MODULUS_LEN: usize = 256;

/// The most inputs of `poseidon_zk_login`.
const MAX_TREE_INPUTS: usize = 64;

fn hash_tree(inputs: &[Fr]) -> Result<Fr, Error> {
    if inputs.len() > MAX_TREE_INPUTS {
        return Err(Error::InvalidLength);
    }
    poseidon_tree(inputs)
}

/// Packs a big-endian byte string into 31-byte big-endian field elements from its end (the first
/// one takes the remainder) and hashes them (fastcrypto's `hash_to_field`
/// with a 248-bit pack width).
fn pack_and_hash(bytes: &[u8]) -> Result<Fr, Error> {
    let mut scalars = Vec::with_capacity(bytes.len().div_ceil(PACK_BYTES));
    let head = bytes.len() % PACK_BYTES;
    if head != 0 {
        scalars.push(crate::zkp::fr_from_be_bytes_mod(&bytes[..head]));
    }
    for chunk in bytes[head..].chunks(PACK_BYTES) {
        scalars.push(crate::zkp::fr_from_be_bytes_mod(chunk));
    }
    hash_tree(&scalars)
}

/// fastcrypto's `hash_ascii_str_to_field`: `s` (each character a byte, so
/// at most U+00FF) zero-padded to `max_len` bytes, packed and hashed.
/// Fails with [`Error::TooLarge`] for a longer string and
/// [`Error::InvalidData`] for a character above U+00FF.
fn hash_ascii_str_to_field(s: &str, max_len: usize) -> Result<Fr, Error> {
    let mut bytes = Vec::with_capacity(max_len);
    for c in s.chars() {
        bytes.push(u8::try_from(u32::from(c)).map_err(|_| Error::InvalidData)?);
    }
    if bytes.len() > max_len {
        return Err(Error::TooLarge);
    }
    bytes.resize(max_len, 0);
    pack_and_hash(&bytes)
}

/// The address seed of an account: `poseidon(H(name), H(value), H(aud),
/// poseidon(salt))`, 32 bytes big-endian, for a key claim (`name` is
/// `"sub"` for the usual accounts, `value` its value), the client id
/// `aud` and the user's salt (a decimal number below the BN254 group
/// order, as salt services return it). Fails with [`Error::InvalidData`]
/// for a bad salt or a non-Latin-1 character and [`Error::TooLarge`] for
/// a claim longer than the circuit takes.
pub fn address_seed(salt: &str, name: &str, value: &str, aud: &str) -> Result<[u8; 32], Error> {
    let salt_hash = hash_tree(&[fr_from_decimal(salt)?])?;
    Ok(address_seed_with_salt_hash(&salt_hash, name, value, aud)?.to_bytes())
}

fn address_seed_with_salt_hash(
    salt_hash: &Fr,
    name: &str,
    value: &str,
    aud: &str,
) -> Result<Fr, Error> {
    hash_tree(&[
        hash_ascii_str_to_field(name, MAX_KEY_CLAIM_NAME_LEN)?,
        hash_ascii_str_to_field(value, MAX_KEY_CLAIM_VALUE_LEN)?,
        hash_ascii_str_to_field(aud, MAX_AUD_VALUE_LEN)?,
        *salt_hash,
    ])
}

/// The decimal form of an address seed, as zkLogin signatures carry it.
pub fn address_seed_to_decimal(seed: &[u8; 32]) -> String {
    let mut buf = [0u8; 78];
    let n = crate::zkp::be32_to_decimal(seed, &mut buf);
    core::str::from_utf8(&buf[..n]).expect("digits").into()
}

impl ZkLoginPublicIdentifier {
    /// The identifier of an account from its OpenID claims: the issuer,
    /// the client id, the key claim and the salt (see [`address_seed`]).
    pub fn from_claims(
        iss: &str,
        aud: &str,
        name: &str,
        value: &str,
        salt: &str,
    ) -> Result<Self, Error> {
        Self::new(iss, &address_seed(salt, name, value, aud)?)
    }
}

/// Which zkLogin verifying key to check proofs against.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub enum ZkLoginEnv {
    /// The key of the trusted-setup ceremony, used by Sui mainnet and
    /// testnet (fastcrypto's `global_pvk`).
    #[default]
    Prod,
    /// The insecure key of Mysten's development prover (fastcrypto's
    /// `insecure_pvk`), for devnet and tests.
    Test,
}

/// A verifying key as circom writes it: `alpha` `(x, y)`, `beta`, `gamma`
/// and `delta` `([x0, x1], [y0, y1])`, and the two `ic` points.
struct CircomVk {
    alpha: [&'static str; 2],
    g2: [[&'static str; 4]; 3],
    ic: [[&'static str; 2]; 2],
}

/// fastcrypto-zkp/src/bn254/zk_login_api.rs `global_pvk`.
const PROD_VK: CircomVk = CircomVk {
    alpha: [
        "21529901943976716921335152104180790524318946701278905588288070441048877064089",
        "7775817982019986089115946956794180159548389285968353014325286374017358010641",
    ],
    g2: [
        [
            "6600437987682835329040464538375790690815756241121776438004683031791078085074",
            "16207344858883952201936462217289725998755030546200154201671892670464461194903",
            "17943105074568074607580970189766801116106680981075272363121544016828311544390",
            "18339640667362802607939727433487930605412455701857832124655129852540230493587",
        ],
        [
            "10857046999023057135944570762232829481370756359578518086990519993285655852781",
            "11559732032986387107991004021392285783925812861821192530917403151452391805634",
            "8495653923123431417604973247489272438418190587263600148770280649306958101930",
            "4082367875863433681332203403145435568316851327593401208105741076214120093531",
        ],
        [
            "19260309516619721648285279557078789954438346514188902804737557357941293711874",
            "2480422554560175324649200374556411861037961022026590718777465211464278308900",
            "14489104692423540990601374549557603533921811847080812036788172274404299703364",
            "12564378633583954025611992187142343628816140907276948128970903673042690269191",
        ],
    ],
    ic: [
        [
            "1607694606386445293170795095076356565829000940041894770459712091642365695804",
            "18066827569413962196795937356879694709963206118612267170825707780758040578649",
        ],
        [
            "20653794344898475822834426774542692225449366952113790098812854265588083247207",
            "3296759704176575765409730962060698204792513807296274014163938591826372646699",
        ],
    ],
};

/// fastcrypto-zkp/src/bn254/zk_login_api.rs `insecure_pvk`.
const TEST_VK: CircomVk = CircomVk {
    alpha: [
        "20491192805390485299153009773594534940189261866228447918068658471970481763042",
        "9383485363053290200918347156157836566562967994039712273449902621266178545958",
    ],
    g2: [
        [
            "6375614351688725206403948262868962793625744043794305715222011528459656738731",
            "4252822878758300859123897981450591353533073413197771768651442665752259397132",
            "10505242626370262277552901082094356697409835680220590971873171140371331206856",
            "21847035105528745403288232691147584728191162732299865338377159692350059136679",
        ],
        [
            "10857046999023057135944570762232829481370756359578518086990519993285655852781",
            "11559732032986387107991004021392285783925812861821192530917403151452391805634",
            "8495653923123431417604973247489272438418190587263600148770280649306958101930",
            "4082367875863433681332203403145435568316851327593401208105741076214120093531",
        ],
        // the development key's delta is its gamma
        [
            "10857046999023057135944570762232829481370756359578518086990519993285655852781",
            "11559732032986387107991004021392285783925812861821192530917403151452391805634",
            "8495653923123431417604973247489272438418190587263600148770280649306958101930",
            "4082367875863433681332203403145435568316851327593401208105741076214120093531",
        ],
    ],
    ic: [
        [
            "20701306374481714853949730154526815782802808896228594855451770849676897643964",
            "2766989084754673216772682210231588284954002353414778477810174100808747060165",
        ],
        [
            "501195541410525737371980194958674422793469475773065719916327137354779402600",
            "13527631693157515024233848630878973193664410306029731429350155106228769355415",
        ],
    ],
};

impl CircomVk {
    fn load(&self) -> VerifyingKey {
        let g2 = |c: &[&str; 4]| {
            groth16::g2_from_circom([c[0], c[1]], [c[2], c[3]], ["1", "0"]).expect("valid key")
        };
        let g1 = |c: &[&str; 2]| groth16::g1_from_circom(c[0], c[1], "1").expect("valid key");
        VerifyingKey {
            alpha: g1(&self.alpha),
            beta: g2(&self.g2[0]),
            gamma: g2(&self.g2[1]),
            delta: g2(&self.g2[2]),
            ic: [g1(&self.ic[0]), g1(&self.ic[1])],
        }
    }
}

impl ZkLoginEnv {
    fn verifying_key(self) -> VerifyingKey {
        match self {
            ZkLoginEnv::Prod => PROD_VK.load(),
            ZkLoginEnv::Test => TEST_VK.load(),
        }
    }
}

/// The ephemeral key as the circuit takes it, `flag || key`, split into
/// its leading bytes and its last 16 (big-endian).
fn split_ephemeral_key(flagged: &[u8]) -> Result<(Fr, Fr), Error> {
    if !(33..=47).contains(&flagged.len()) {
        return Err(Error::InvalidLength);
    }
    let (a, b) = flagged.split_at(flagged.len() - 16);
    Ok((
        crate::zkp::fr_from_be_bytes_mod(a),
        crate::zkp::fr_from_be_bytes_mod(b),
    ))
}

/// The OAuth nonce an ephemeral key commits to (fastcrypto's `get_nonce`):
/// the base64url of the last 20 bytes of `poseidon(key halves, max_epoch,
/// randomness)`, for `flag || key` and a decimal randomness.
pub fn nonce(
    flagged_ephemeral_key: &[u8],
    max_epoch: u64,
    randomness: &str,
) -> Result<String, Error> {
    let (a, b) = split_ephemeral_key(flagged_ephemeral_key)?;
    let h = hash_tree(&[a, b, Fr::from_u64(max_epoch), fr_from_decimal(randomness)?])?;
    Ok(crate::zkp::b64url_encode(&h.to_bytes()[12..]))
}

impl ZkLoginAuthenticator {
    /// The JWT header's key id and algorithm.
    fn header_kid(&self) -> Result<String, Error> {
        let header = crate::zkp::b64url_decode(&self.header_base64)?;
        let alg = json_string(&header, b"alg").ok_or(Error::InvalidData)?;
        if alg != "RS256" {
            return Err(Error::UnsupportedScheme);
        }
        Ok(json_string(&header, b"kid")
            .ok_or(Error::InvalidData)?
            .into())
    }

    /// The key id (`kid`) of the JWT header, which names the provider key
    /// the token was signed with. Fails with [`Error::InvalidData`] for a
    /// header without one and [`Error::UnsupportedScheme`] for an `alg`
    /// other than `RS256`.
    pub fn kid(&self) -> Result<String, Error> {
        self.header_kid()
    }

    /// The proof's public input: the Poseidon hash of the ephemeral key,
    /// address seed, max epoch, `iss` piece and offset, header and the
    /// provider key's modulus (big-endian, at most 2048 bits), as a decimal
    /// number. Fails with [`Error::TooLarge`] for a header, `iss` piece or
    /// modulus the circuit does not take.
    pub fn public_inputs_hash(&self, modulus: &[u8]) -> Result<String, Error> {
        Ok(fr_to_decimal(&self.inputs_hash(modulus)?))
    }

    /// The ephemeral key, `flag || key`.
    fn flagged_ephemeral_key(&self) -> Result<Vec<u8>, Error> {
        let eph = self.ephemeral_signature()?;
        let mut flagged = vec![eph.scheme().flag()];
        flagged.extend_from_slice(eph.public_key());
        Ok(flagged)
    }

    fn inputs_hash(&self, modulus: &[u8]) -> Result<Fr, Error> {
        self.inputs_hash_for(&self.flagged_ephemeral_key()?, modulus)
    }

    fn inputs_hash_for(&self, flagged: &[u8], modulus: &[u8]) -> Result<Fr, Error> {
        if self.header_base64.len() > MAX_HEADER_BASE64_LEN {
            return Err(Error::TooLarge);
        }
        let (first, second) = split_ephemeral_key(flagged)?;
        let seed = fr_from_decimal(&self.address_seed)?;
        let skip = modulus.iter().take_while(|&&b| b == 0).count();
        let modulus = &modulus[skip..];
        if modulus.len() > MAX_RSA_MODULUS_LEN {
            return Err(Error::TooLarge);
        }
        let mut padded = [0u8; MAX_RSA_MODULUS_LEN];
        padded[MAX_RSA_MODULUS_LEN - modulus.len()..].copy_from_slice(modulus);
        hash_tree(&[
            first,
            second,
            seed,
            Fr::from_u64(self.max_epoch),
            hash_ascii_str_to_field(&self.iss_base64_details, MAX_ISS_BASE64_LEN)?,
            Fr::from_u64(u64::from(self.iss_index_mod_4)),
            hash_ascii_str_to_field(&self.header_base64, MAX_HEADER_BASE64_LEN)?,
            pack_and_hash(&padded)?,
        ])
    }

    fn proof(&self) -> Result<Proof, Error> {
        let g1 = |p: &[String]| -> Result<_, Error> {
            match p {
                [x, y, z] => groth16::g1_from_circom(x, y, z),
                _ => Err(Error::InvalidPoint),
            }
        };
        let b = match &self.proof_b[..] {
            [x, y, z] if x.len() == 2 && y.len() == 2 && z.len() == 2 => {
                groth16::g2_from_circom([&x[0], &x[1]], [&y[0], &y[1]], [&z[0], &z[1]])?
            }
            _ => return Err(Error::InvalidPoint),
        };
        Ok(Proof {
            a: g1(&self.proof_a)?,
            b,
            c: g1(&self.proof_c)?,
        })
    }

    /// Verifies the proof alone (not the ephemeral signature) against a
    /// provider key, which must be the one the header's `kid` names for
    /// the issuer. Fails with [`Error::MissingKey`] if `jwks` has no such
    /// key, [`Error::InvalidSignature`] if the proof does not verify, and
    /// as [`public_inputs_hash`](Self::public_inputs_hash) does.
    pub fn verify_proof(&self, jwks: &[RsaJwk], env: ZkLoginEnv) -> Result<(), Error> {
        self.verify_proof_for(&self.flagged_ephemeral_key()?, jwks, env)
    }

    fn verify_proof_for(
        &self,
        flagged: &[u8],
        jwks: &[RsaJwk],
        env: ZkLoginEnv,
    ) -> Result<(), Error> {
        let iss = self.iss()?;
        let kid = self.header_kid()?;
        let jwk = RsaJwk::find(jwks, &iss, &kid).ok_or(Error::MissingKey)?;
        decimal_to_be32(&self.address_seed)?;
        let input = self.inputs_hash_for(flagged, &jwk.n)?;
        let proof = self.proof()?;
        if groth16::verify(&env.verifying_key(), &proof, &input) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    /// Verifies the signature of a 32-byte intent digest, as the
    /// validators do: the ephemeral key's signature of the digest, and the
    /// proof (see [`verify_proof`](Self::verify_proof)). The account is
    /// the one of [`address`](Self::address) (or its legacy form); the max
    /// epoch is the caller's to check.
    pub fn verify_digest(
        &self,
        digest: &[u8; 32],
        jwks: &[RsaJwk],
        env: ZkLoginEnv,
    ) -> Result<(), Error> {
        let eph: Signature = self.ephemeral_signature()?;
        if !eph.verify_digest(digest) {
            return Err(
                if eph.scheme() == super::SignatureScheme::Secp256k1 && !cfg!(feature = "secp256k1")
                {
                    Error::UnsupportedScheme
                } else {
                    Error::InvalidSignature
                },
            );
        }
        self.verify_proof(jwks, env)
    }
}

/// The address of a zkLogin account from its claims (see
/// [`ZkLoginPublicIdentifier::from_claims`]).
pub fn address(
    iss: &str,
    aud: &str,
    name: &str,
    value: &str,
    salt: &str,
) -> Result<Address, Error> {
    Ok(ZkLoginPublicIdentifier::from_claims(iss, aud, name, value, salt)?.address())
}

#[cfg(test)]
mod tests;

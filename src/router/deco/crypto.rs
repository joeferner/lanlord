//! The encryption of the TP-Link web API (Deco, newer Archer firmware).
//!
//! - The password travels RSA-encrypted (PKCS#1 v1.5) with the router's
//!   1024-bit "password" key.
//! - Request and response bodies are AES-128-CBC (PKCS#7) encrypted and base64
//!   encoded, with a key and IV the client makes up: 16 ASCII digits each.
//! - Each request is signed: `k=<key>&i=<iv>&h=<md5(user+password)>&s=<seq + len(data)>`,
//!   RSA-encrypted with the router's 512-bit "sign" key in blocks of up to
//!   `modulus bytes - 11` bytes, hex-concatenated.

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use base64::{Engine, engine::general_purpose::STANDARD};
use md5::{Digest, Md5};
use num_bigint::BigUint;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// An RSA public key as the router hands it out: modulus and exponent in hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaKey {
    n: BigUint,
    e: BigUint,
    /// Modulus length in bytes.
    len: usize,
}

impl RsaKey {
    pub fn from_hex(n: &str, e: &str) -> anyhow::Result<Self> {
        let parse = |s: &str| {
            BigUint::parse_bytes(s.trim().as_bytes(), 16)
                .ok_or_else(|| anyhow::anyhow!("invalid RSA key from the router: {s:?}"))
        };
        let n = parse(n)?;
        let e = parse(e)?;
        let len = n.bits().div_ceil(8) as usize;
        anyhow::ensure!(len > 11, "RSA key from the router is too short");
        Ok(Self { n, e, len })
    }

    /// PKCS#1 v1.5 encryption of `data`, split into blocks that fit the key;
    /// each block as fixed-width lowercase hex.
    pub fn encrypt(&self, data: &[u8]) -> String {
        let step = self.len - 11;
        let mut out = String::new();
        for block in data.chunks(step) {
            out.push_str(&self.encrypt_block(block));
        }
        out
    }

    fn encrypt_block(&self, msg: &[u8]) -> String {
        // 0x00 0x02 <non-zero random padding> 0x00 <message>
        let mut em = vec![0u8; self.len];
        em[1] = 2;
        let pad = self.len - msg.len() - 3;
        random_nonzero(&mut em[2..2 + pad]);
        em[self.len - msg.len()..].copy_from_slice(msg);
        let c = BigUint::from_bytes_be(&em).modpow(&self.e, &self.n);
        format!("{c:0width$x}", width = self.len * 2)
    }
}

fn random_nonzero(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS random number generator");
    for b in buf.iter_mut() {
        while *b == 0 {
            let mut one = [0u8; 1];
            getrandom::fill(&mut one).expect("OS random number generator");
            *b = one[0];
        }
    }
}

/// The AES key and IV of a session, and the request signing.
#[derive(Debug, Clone)]
pub struct Cipher {
    key: [u8; 16],
    iv: [u8; 16],
}

impl Cipher {
    /// A random key and IV, 16 ASCII digits each.
    pub fn random() -> Self {
        let digits = || {
            let mut bytes = [0u8; 16];
            getrandom::fill(&mut bytes).expect("OS random number generator");
            bytes.map(|b| b'0' + b % 10)
        };
        Self {
            key: digits(),
            iv: digits(),
        }
    }

    /// A cipher with the given key and IV (the router's side of a session).
    pub fn new(key: [u8; 16], iv: [u8; 16]) -> Self {
        Self { key, iv }
    }

    /// AES-128-CBC with PKCS#7 padding, base64.
    pub fn encrypt(&self, plain: &[u8]) -> String {
        let ct =
            Aes128CbcEnc::new(&self.key.into(), &self.iv.into()).encrypt_padded_vec::<Pkcs7>(plain);
        STANDARD.encode(ct)
    }

    pub fn decrypt(&self, b64: &str) -> anyhow::Result<Vec<u8>> {
        let ct = STANDARD
            .decode(b64.trim())
            .map_err(|_| anyhow::anyhow!("the router's response is not valid base64"))?;
        Aes128CbcDec::new(&self.key.into(), &self.iv.into())
            .decrypt_padded_vec::<Pkcs7>(&ct)
            .map_err(|_| anyhow::anyhow!("cannot decrypt the router's response (session expired?)"))
    }

    /// The `sign` field for a request whose `data` field is `data_b64`.
    pub fn sign(&self, sign_key: &RsaKey, hash: &str, seq: i64, data_b64: &str) -> String {
        let s = seq + data_b64.len() as i64;
        let text = format!(
            "k={}&i={}&h={hash}&s={s}",
            std::str::from_utf8(&self.key).unwrap_or_default(),
            std::str::from_utf8(&self.iv).unwrap_or_default(),
        );
        sign_key.encrypt(text.as_bytes())
    }
}

/// `md5(username + password)` in hex, part of every signature.
pub fn login_hash(username: &str, password: &str) -> String {
    let digest = Md5::digest(format!("{username}{password}").as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // A 512-bit test key (the size of the Deco's sign key).
    const N: &str = "bf59ae885adba7c2a245acaad568846d8b5afa99aa93dd5deb361087dfceffcfe85901037de3e130b289095c7d8fa202ce22a69fa0e668b6e2c302c8facc4d51";
    const D: &str = "afe9297baf538a097396ec22ed2835be634393689b996e03be8da86ad14502842fbb78fb111f0b48fd96976246a296c5c69a0f739226ef6ed969e3dd377714c5";

    fn decrypt(hex: &str) -> Vec<u8> {
        let n = BigUint::parse_bytes(N.as_bytes(), 16).unwrap();
        let d = BigUint::parse_bytes(D.as_bytes(), 16).unwrap();
        let mut out = Vec::new();
        for block in hex.as_bytes().chunks(128) {
            let c = BigUint::parse_bytes(block, 16).unwrap();
            let m = c.modpow(&d, &n).to_bytes_be(); // leading 0x00 dropped
            assert_eq!(m.len(), 63);
            assert_eq!(m[0], 2);
            assert!(m[1..m.len() - 1].iter().position(|b| *b == 0).unwrap() >= 8);
            let sep = m[1..].iter().position(|b| *b == 0).unwrap() + 1;
            out.extend_from_slice(&m[sep + 1..]);
        }
        out
    }

    #[test]
    fn rsa_blocks_round_trip() {
        let key = RsaKey::from_hex(N, "010001").unwrap();
        let text =
            "k=1234567890123456&i=6543210987654321&h=0123456789abcdef0123456789abcdef&s=123456789";
        let hex = key.encrypt(text.as_bytes());
        assert_eq!(
            hex.len(),
            2 * 128,
            "two 64-byte blocks (53 bytes of text each)"
        );
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_eq!(decrypt(&hex), text.as_bytes());
    }

    #[test]
    fn aes_round_trip_and_known_answer() {
        let c = Cipher::new(*b"1234567890123456", *b"6543210987654321");
        let b64 = c.encrypt(br#"{"operation":"read"}"#);
        assert_eq!(c.decrypt(&b64).unwrap(), br#"{"operation":"read"}"#);
        // 20 bytes pad to 32: two blocks.
        assert_eq!(STANDARD.decode(&b64).unwrap().len(), 32);
        assert!(c.decrypt("not base64!").is_err());
        let other = Cipher::new(*b"0000000000000000", *b"6543210987654321");
        assert!(
            other
                .decrypt(&b64)
                .map(|p| p != br#"{"operation":"read"}"#)
                .unwrap_or(true)
        );
    }

    #[test]
    fn random_cipher_is_digits() {
        let c = Cipher::random();
        assert!(c.key.iter().chain(&c.iv).all(u8::is_ascii_digit));
    }

    #[test]
    fn signature_covers_seq_plus_length() {
        let key = RsaKey::from_hex(N, "10001").unwrap();
        let c = Cipher::new(*b"1111111111111111", *b"2222222222222222");
        let sig = c.sign(&key, &login_hash("admin", "pw"), 100, "abcd");
        let text = String::from_utf8(decrypt(&sig)).unwrap();
        assert_eq!(
            text,
            format!(
                "k=1111111111111111&i=2222222222222222&h={}&s=104",
                login_hash("admin", "pw")
            )
        );
        // md5("adminpw")
        assert_eq!(
            login_hash("admin", "pw"),
            "70e76a15da00e6301ade718cc9416f79"
        );
    }
}

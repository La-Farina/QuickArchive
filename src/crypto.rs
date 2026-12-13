// SPDX-License-Identifier: GPL-3.0-or-later
use anyhow::{anyhow, ensure, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;
pub type Key = Zeroizing<[u8; 32]>;
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut n = [0; N];
    getrandom::getrandom(&mut n).map_err(|e| anyhow!("{e}"))?;
    Ok(n)
}
pub fn seal(key: &Key, aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<24>()?;
    let mut out = nonce.to_vec();
    out.extend(
        XChaCha20Poly1305::new((&**key).into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: data, aad })
            .map_err(|_| anyhow!("encryption failed"))?,
    );
    Ok(out)
}
pub fn open(key: &Key, aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    ensure!(data.len() >= 40, "truncated encrypted record");
    XChaCha20Poly1305::new((&**key).into())
        .decrypt(
            XNonce::from_slice(&data[..24]),
            Payload {
                msg: &data[24..],
                aad,
            },
        )
        .map_err(|_| anyhow!("wrong password or damaged archive"))
}
fn password_key(password: &[u8], salt: &[u8]) -> Result<Key> {
    let mut key = Key::new([0; 32]);
    let params = Params::new(65536, 3, 1, None).map_err(|e| anyhow!("{e}"))?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut key[..])
        .map_err(|e| anyhow!("{e}"))?;
    Ok(key)
}
const MAGIC: &[u8] = b"FoldArc/1";
pub fn wrap(master: &Key, pass: &[u8]) -> Result<Vec<u8>> {
    let salt = random::<16>()?;
    let mut out = MAGIC.to_vec();
    out.extend(salt);
    out.extend(seal(&password_key(pass, &salt)?, MAGIC, &master[..])?);
    Ok(out)
}
pub fn unwrap(data: &[u8], pass: &[u8]) -> Result<Key> {
    ensure!(
        data.len() == MAGIC.len() + 16 + 72 && data.starts_with(MAGIC),
        "unsupported QuickArchive header"
    );
    let p = MAGIC.len() + 16;
    let plain = Zeroizing::new(open(
        &password_key(pass, &data[MAGIC.len()..p])?,
        MAGIC,
        &data[p..],
    )?);
    Ok(Key::new(plain.as_slice().try_into()?))
}
pub struct Keys {
    pub meta: Key,
    pub data: Key,
    pub ids: Key,
}
impl Keys {
    pub fn new(master: &Key) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(MAGIC), &master[..]);
        let derive = |label: &[u8]| {
            let mut k = Key::new([0; 32]);
            hk.expand(label, &mut k[..]).expect("fixed HKDF size");
            k
        };
        Self {
            meta: derive(b"entries"),
            data: derive(b"payloads"),
            ids: derive(b"identifiers"),
        }
    }
    pub fn id(&self, domain: u8, parts: &[&[u8]]) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(&self.ids);
        h.update(&[domain]);
        for p in parts {
            h.update(p);
        }
        *h.finalize().as_bytes()
    }
}

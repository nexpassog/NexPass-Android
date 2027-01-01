//! NexPass key hierarchy.
//!
//! A random vault key encrypts entries. That key is stored only in wrapped
//! form: once under the master password (Argon2id) and once under a random
//! recovery key (HKDF). Nothing stored or synced can decrypt on its own.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const MIN_PASSWORD_CHARS: usize = 12;
const NONCE_LEN: usize = 12;
const AAD_PASSWORD: &[u8] = b"nexpass/v2/wrap/password";
const AAD_RECOVERY: &[u8] = b"nexpass/v2/wrap/recovery";
const AAD_ENTRY: &str = "nexpass/v2/entry/";

type Secret = Zeroizing<[u8; 32]>;

#[derive(Debug, PartialEq)]
pub enum Error {
    WeakPassword,
    /// Wrong secret, or the data was altered.
    Decrypt,
    Format,
    Kdf,
}

pub struct VaultKey(Secret);

/// Safe to store and sync. KDF cost is fixed by the format version, so a
/// server cannot lower it.
#[derive(Clone)]
pub struct VaultHeader {
    pub salt: [u8; 16],
    pub wrapped_by_password: Vec<u8>,
    pub wrapped_by_recovery: Vec<u8>,
}

pub struct NewVault {
    pub header: VaultHeader,
    pub key: VaultKey,
    /// Show once to the user. Never store it.
    pub recovery_key: Zeroizing<String>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

fn encrypt(key: &Secret, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, Error> {
    let nonce: [u8; NONCE_LEN] = random();
    let ct = Aes256Gcm::new((&**key).into())
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad })
        .map_err(|_| Error::Format)?;
    Ok([&nonce[..], &ct[..]].concat())
}

fn decrypt(key: &Secret, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if sealed.len() < NONCE_LEN {
        return Err(Error::Format);
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    Aes256Gcm::new((&**key).into())
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

fn password_kek(password: &str, salt: &[u8]) -> Result<Secret, Error> {
    // 64 MiB, 3 passes, 1 lane.
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|_| Error::Kdf)?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut *out)
        .map_err(|_| Error::Kdf)?;
    Ok(out)
}

fn recovery_kek(recovery_key: &str) -> Result<Secret, Error> {
    let hex: String = recovery_key
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Format);
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    for (i, byte) in raw.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| Error::Format)?;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, &*raw)
        .expand(AAD_RECOVERY, &mut *out)
        .map_err(|_| Error::Kdf)?;
    Ok(out)
}

fn vault_key_from(bytes: Zeroizing<Vec<u8>>) -> Result<VaultKey, Error> {
    let mut key = Zeroizing::new([0u8; 32]);
    if bytes.len() != key.len() {
        return Err(Error::Format);
    }
    key.copy_from_slice(&bytes);
    Ok(VaultKey(key))
}

fn wrap_with_password(key: &VaultKey, password: &str) -> Result<([u8; 16], Vec<u8>), Error> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Error::WeakPassword);
    }
    let salt: [u8; 16] = random();
    let wrapped = encrypt(&password_kek(password, &salt)?, AAD_PASSWORD, &*key.0)?;
    Ok((salt, wrapped))
}

pub fn create_vault(password: &str) -> Result<NewVault, Error> {
    let key = VaultKey(Zeroizing::new(random()));
    let (salt, wrapped_by_password) = wrap_with_password(&key, password)?;

    let raw: Secret = Zeroizing::new(random());
    let mut recovery_key = Zeroizing::new(String::with_capacity(79));
    for (i, b) in raw.iter().enumerate() {
        if i > 0 && i % 2 == 0 {
            recovery_key.push('-');
        }
        recovery_key.push_str(&format!("{b:02x}"));
    }
    let wrapped_by_recovery = encrypt(&recovery_kek(&recovery_key)?, AAD_RECOVERY, &*key.0)?;

    let header = VaultHeader { salt, wrapped_by_password, wrapped_by_recovery };
    Ok(NewVault { header, key, recovery_key })
}

impl VaultHeader {
    pub fn unlock(&self, password: &str) -> Result<VaultKey, Error> {
        let kek = password_kek(password, &self.salt)?;
        vault_key_from(decrypt(&kek, AAD_PASSWORD, &self.wrapped_by_password)?)
    }

    pub fn recover(&self, recovery_key: &str) -> Result<VaultKey, Error> {
        let kek = recovery_kek(recovery_key)?;
        vault_key_from(decrypt(&kek, AAD_RECOVERY, &self.wrapped_by_recovery)?)
    }

    /// New password, same vault key: entries need no re-encryption.
    pub fn with_password(&self, key: &VaultKey, password: &str) -> Result<VaultHeader, Error> {
        let (salt, wrapped_by_password) = wrap_with_password(key, password)?;
        Ok(VaultHeader { salt, wrapped_by_password, ..self.clone() })
    }
}

impl VaultKey {
    /// `record_id` is authenticated, so ciphertexts cannot be swapped between records.
    pub fn seal(&self, record_id: &str, plain: &[u8]) -> Result<Vec<u8>, Error> {
        encrypt(&self.0, format!("{AAD_ENTRY}{record_id}").as_bytes(), plain)
    }

    pub fn open(&self, record_id: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        decrypt(&self.0, format!("{AAD_ENTRY}{record_id}").as_bytes(), sealed)
    }
}

/// Read-only access to data written by app versions up to 6.1.3, for migration.
pub struct LegacyKey(Secret);

impl LegacyKey {
    /// The old app feeds the salt *string* bytes to `Argon2::default()`.
    pub fn derive(pin: &str, salt_b64: &str) -> Result<Self, Error> {
        let mut out = Zeroizing::new([0u8; 32]);
        Argon2::default()
            .hash_password_into(pin.as_bytes(), salt_b64.as_bytes(), &mut *out)
            .map_err(|_| Error::Kdf)?;
        Ok(Self(out))
    }

    pub fn decrypt_b64(&self, ct_b64: &str, nonce_b64: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut sealed = b64(nonce_b64)?;
        if sealed.len() != NONCE_LEN {
            return Err(Error::Format);
        }
        sealed.extend(b64(ct_b64)?);
        decrypt(&self.0, b"", &sealed)
    }
}

fn b64(s: &str) -> Result<Vec<u8>, Error> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.decode(s).map_err(|_| Error::Format)
}

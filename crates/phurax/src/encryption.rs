//! Field encryption: values sealed by the application before they reach the
//! database, so backups, replicas and database administrators see only
//! ciphertext.
//!
//! ```toml
//! [encryption]
//! primary = "k2026"
//!
//! [encryption.keys.k2026]
//! key = "…"          # PHURAX_ENCRYPTION__KEYS__K2026__KEY, from `cargo-phurax encryption-key k2026`
//! ```
//!
//! Two kinds of keys:
//!
//! - `key`: a 256-bit AES key. AES-256 keeps 128 bits of security against a
//!   quantum computer (Grover), so values sealed today stay sealed.
//! - `public_key` / `private_key`: a hybrid post-quantum key pair,
//!   ML-KEM-768 (FIPS 203) with X25519. Instances with only the public key can
//!   seal but never open: an intake service writes card holder or health data
//!   that only the back office reads. Each value gets its own key from both
//!   key exchanges; it stays sealed as long as either of them holds.
//!
//! A sealed value is `pxe1.<key id>.<base64url>`. The *context* (say
//! `"patients.diagnosis"` plus the row id) is bound into it: a value copied
//! to another column or row does not open there.
//!
//! A hybrid value by itself does not say who sealed it: the public key is
//! no secret, so anyone holding it (a database writer, a compromised
//! replica) can seal a new value that opens. To make the back office open
//! only values its intake services sealed, give the key a sender key pair
//! (ML-DSA-65, FIPS 204): `signing_key` (secret, where values are sealed)
//! signs every new value, and with `verify_key` (where values are opened)
//! a value of that key opens only with a valid signature; unsigned values
//! of that key are refused. Values sealed before keep opening only under
//! keys without `verify_key`: rotate to a new key id with a sender key
//! pair, move the old values, then retire the old key.
//! [`reseal`](Encryption::reseal) refuses to move unsigned values into an
//! authenticated key (a database writer may have planted them);
//! [`reseal_unverified`](Encryption::reseal_unverified) moves values you
//! vouch for. While the primary key authenticates (an AES key, or a hybrid
//! key with `verify_key`), a hybrid key with `private_key` but without
//! `verify_key` stops the start: it would open values anyone with its
//! public key sealed, in any column. Set `allow_unsigned = true` on it for
//! the migration window.
//!
//! ```toml
//! [encryption.keys.pq2027]
//! public_key = "…"
//! signing_key = "…"   # intake: PHURAX_ENCRYPTION__KEYS__PQ2027__SIGNING_KEY
//! verify_key = "…"    # back office (with private_key)
//! ```

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use aws_lc_rs::agreement;
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use aws_lc_rs::{aead, hkdf, hmac, kem};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use phurax_core::{BoxFuture, Component, Config, Container, Error, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

const PREFIX: &str = "pxe1";
const SYMMETRIC: u8 = 1;
const HYBRID: u8 = 2;
/// A hybrid value with the sender's ML-DSA-65 signature appended.
const HYBRID_SIGNED: u8 = 3;
/// ML-DSA-65 seed (`signing_key`).
const SIGNING_SEED_LEN: usize = 32;
/// ML-DSA-65 public key (`verify_key`).
pub const VERIFY_KEY_LEN: usize = 1952;
const SIGNATURE_LEN: usize = 3309;
const SALT_LEN: usize = 32;
const TAG_LEN: usize = 16;
const X25519_LEN: usize = 32;
const MLKEM_EK_LEN: usize = 1184;
const MLKEM_DK_LEN: usize = 2400;
const MLKEM_CT_LEN: usize = 1088;
/// Public key: ML-KEM-768 encapsulation key, then the X25519 public key.
pub const PUBLIC_KEY_LEN: usize = MLKEM_EK_LEN + X25519_LEN;
/// Private key: ML-KEM-768 decapsulation key, then the X25519 private key.
pub const PRIVATE_KEY_LEN: usize = MLKEM_DK_LEN + X25519_LEN;
/// The largest value [`Encryption::seal`] accepts, serialized.
pub const MAX_PLAINTEXT: usize = 1024 * 1024;
const MAX_CONTEXT: usize = 256;

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EncryptionConfig {
    primary: Option<String>,
    index_key: Option<String>,
    keys: BTreeMap<String, KeyConfig>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyConfig {
    key: Option<String>,
    public_key: Option<String>,
    private_key: Option<String>,
    /// Hybrid keys: the sender's ML-DSA-65 seed; new values are signed.
    #[serde(default)]
    signing_key: Option<String>,
    /// Hybrid keys: the sender's ML-DSA-65 public key; only values with
    /// its valid signature open.
    #[serde(default)]
    verify_key: Option<String>,
    /// Hybrid keys without `verify_key`: their values open although the
    /// primary key authenticates (a migration window).
    #[serde(default)]
    allow_unsigned: bool,
}

enum Key {
    Symmetric(hkdf::Prk),
    Hybrid {
        encapsulation: kem::EncapsulationKey,
        x25519_public: [u8; X25519_LEN],
        private: Option<(kem::DecapsulationKey, agreement::PrivateKey)>,
        /// Signs new values (`signing_key`).
        signing: Option<PqdsaKeyPair>,
        /// Values must carry its signature (`verify_key`).
        verify: Option<Vec<u8>>,
    },
}

struct Inner {
    primary: String,
    keys: HashMap<String, Key>,
    index: Option<hkdf::Prk>,
    ephemeral: bool,
}

/// Seals values for storage and opens them again. Inject it with
/// `#[inject] encryption: Encryption`; configure `[encryption]`.
#[derive(Clone)]
pub struct Encryption {
    inner: Arc<Inner>,
}

impl Component for Encryption {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move { Self::from_config(c.config()) })
    }
}

fn config_error(msg: impl std::fmt::Display) -> Error {
    Error::config(format!("encryption: {msg}"))
}

/// A failure that must not tell the caller (or an attacker) more: the
/// reason goes to the log.
fn sealed_error(reason: &str) -> Error {
    tracing::warn!(reason, "encryption: a sealed value does not open");
    Error::internal(std::io::Error::other(
        "a sealed value does not open (other context, altered, or a key that is not configured)",
    ))
}

fn decode_key(id: &str, field: &str, value: &str, len: usize) -> Result<Vec<u8>> {
    let env = format!(
        "PHURAX_ENCRYPTION__KEYS__{}__{}",
        id.to_ascii_uppercase(),
        field.to_ascii_uppercase()
    );
    let bytes = B64.decode(value.trim()).map_err(|_| {
        config_error(format!(
            "encryption.keys.{id}.{field} ({env}) is not base64url; create keys with \
             `cargo-phurax encryption-key {id}`"
        ))
    })?;
    if bytes.len() != len {
        return Err(config_error(format!(
            "encryption.keys.{id}.{field} ({env}) has {} bytes, not {len}; create keys with \
             `cargo-phurax encryption-key {id}`",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn valid_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(prk: &hkdf::Prk, info: &[&[u8]], len: usize) -> Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    prk.expand(info, Len(len))
        .and_then(|okm| okm.fill(&mut out))
        .map_err(|_| Error::internal(std::io::Error::other("encryption: HKDF failed")))?;
    Ok(out)
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    aws_lc_rs::rand::fill(&mut out)
        .map_err(|_| Error::internal(std::io::Error::other("encryption: no randomness")))?;
    Ok(out)
}

fn aes(key: &[u8]) -> Result<aead::LessSafeKey> {
    aead::UnboundKey::new(&aead::AES_256_GCM, key)
        .map(aead::LessSafeKey::new)
        .map_err(|_| Error::internal(std::io::Error::other("encryption: bad AES key")))
}

/// What the ciphertext is bound to besides its key: format, key id, the
/// header (mode and key exchange data) and the caller's context.
fn associated_data(id: &str, header: &[u8], context: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PREFIX.len() + id.len() + header.len() + context.len() + 2);
    aad.extend_from_slice(PREFIX.as_bytes());
    aad.push(0);
    aad.extend_from_slice(id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(header);
    aad.extend_from_slice(context.as_bytes());
    aad
}

/// The key of one hybrid value: both shared secrets, bound to the X25519
/// keys of both sides (the ML-KEM ciphertext is already bound by ML-KEM).
fn hybrid_key(mlkem: &[u8], x25519: &[u8], ephemeral: &[u8], recipient: &[u8]) -> Result<Vec<u8>> {
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(mlkem);
    ikm.extend_from_slice(x25519);
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"phurax/encryption/v1/hybrid").extract(&ikm);
    expand(&prk, &[ephemeral, recipient], 32)
}

fn x25519_agree(private: &agreement::PrivateKey, public: &[u8]) -> Result<Vec<u8>> {
    agreement::agree(
        private,
        agreement::UnparsedPublicKey::new(&agreement::X25519, public),
        (),
        |secret| Ok(secret.to_vec()),
    )
    .map_err(|()| sealed_error("X25519 key agreement failed"))
}

fn check_context(context: &str) -> Result<()> {
    if context.is_empty() || context.len() > MAX_CONTEXT {
        return Err(Error::bad_request(format!(
            "encryption: the context (\"table.column\", maybe with the row id) has 1 to \
             {MAX_CONTEXT} bytes"
        )));
    }
    Ok(())
}

impl Encryption {
    fn from_config(config: &Config) -> Result<Self> {
        let cfg: EncryptionConfig = config.get_section("encryption")?;
        if cfg.keys.is_empty() {
            if !config.profile().is_dev_or_test() {
                return Err(config_error(
                    "no keys: run `cargo-phurax encryption-key k1`, put the key in the \
                     environment (PHURAX_ENCRYPTION__KEYS__K1__KEY) and set \
                     [encryption] primary = \"k1\"",
                ));
            }
            // Dev and test: a key for this run only; values do not survive
            // a restart.
            let key = random::<32>()?;
            let index = random::<32>()?;
            return Ok(Self {
                inner: Arc::new(Inner {
                    primary: "dev".into(),
                    keys: HashMap::from([(
                        "dev".to_string(),
                        Key::Symmetric(hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &key)),
                    )]),
                    index: Some(hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &index)),
                    ephemeral: true,
                }),
            });
        }
        let mut keys = HashMap::new();
        for (id, k) in &cfg.keys {
            if !valid_id(id) {
                return Err(config_error(format!(
                    "key id `{id}`: 1–32 lowercase letters, digits or `_` (it is stored in every \
                     sealed value)"
                )));
            }
            if k.public_key.is_none() && (k.signing_key.is_some() || k.verify_key.is_some()) {
                return Err(config_error(format!(
                    "encryption.keys.{id}: signing_key and verify_key are for hybrid keys \
                     (public_key); AES keys already authenticate their values"
                )));
            }
            let key = match (&k.key, &k.public_key, &k.private_key) {
                (Some(key), None, None) => {
                    let bytes = decode_key(id, "key", key, 32)?;
                    Key::Symmetric(hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &bytes))
                }
                (None, Some(public), private) => {
                    let public = decode_key(id, "public_key", public, PUBLIC_KEY_LEN)?;
                    let (ek, x) = public.split_at(MLKEM_EK_LEN);
                    let encapsulation =
                        kem::EncapsulationKey::new(&kem::ML_KEM_768, ek).map_err(|_| {
                            config_error(format!("encryption.keys.{id}.public_key is not valid"))
                        })?;
                    let mut x25519_public = [0u8; X25519_LEN];
                    x25519_public.copy_from_slice(x);
                    let private = match private {
                        None => None,
                        Some(private) => {
                            let private = decode_key(id, "private_key", private, PRIVATE_KEY_LEN)?;
                            Some(hybrid_private(id, &private, &public)?)
                        }
                    };
                    let (signing, verify) = sender_keys(id, k)?;
                    Key::Hybrid {
                        encapsulation,
                        x25519_public,
                        private,
                        signing,
                        verify,
                    }
                }
                _ => {
                    return Err(config_error(format!(
                        "encryption.keys.{id}: set either `key` (AES-256) or `public_key` \
                         (and `private_key` where values are opened)"
                    )));
                }
            };
            keys.insert(id.clone(), key);
        }
        let primary = match (&cfg.primary, cfg.keys.len()) {
            (Some(p), _) => p.clone(),
            (None, 1) => cfg.keys.keys().next().cloned().unwrap_or_default(),
            (None, _) => {
                return Err(config_error(
                    "several keys: set [encryption] primary to the one that seals new values",
                ));
            }
        };
        if !keys.contains_key(&primary) {
            return Err(config_error(format!(
                "primary = \"{primary}\" has no [encryption.keys.{primary}]"
            )));
        }
        // Values are opened under the key their id names. A hybrid key
        // without verify_key opens any value sealed with its public key
        // (no secret), so next to an authenticating primary it would let a
        // database writer plant values in columns the primary protects.
        let primary_authenticates = match &keys[&primary] {
            Key::Symmetric(_) => true,
            Key::Hybrid { verify, .. } => verify.is_some(),
        };
        for (id, k) in &cfg.keys {
            let opens_unsigned = matches!(
                keys.get(id),
                Some(Key::Hybrid {
                    private: Some(_),
                    verify: None,
                    ..
                })
            );
            if k.allow_unsigned && !opens_unsigned {
                return Err(config_error(format!(
                    "encryption.keys.{id}.allow_unsigned is for hybrid keys with private_key and \
                     without verify_key; remove it"
                )));
            }
            if primary_authenticates && opens_unsigned && !k.allow_unsigned {
                return Err(config_error(format!(
                    "encryption.keys.{id} opens values anyone with its public key can seal (no \
                     verify_key), next to the authenticating primary \"{primary}\": anyone who can \
                     write to the database could plant values. Give it the sender's verify_key, \
                     or set encryption.keys.{id}.allow_unsigned = true while its values are moved \
                     (`reseal_unverified`), then retire it"
                )));
            }
        }
        let index = match &cfg.index_key {
            None => None,
            Some(v) => {
                let bytes = B64
                    .decode(v.trim())
                    .ok()
                    .filter(|b| b.len() == 32)
                    .ok_or_else(|| {
                        config_error(
                            "index_key (PHURAX_ENCRYPTION__INDEX_KEY) is not 32 bytes of \
                             base64url; create one with `cargo-phurax encryption-key --index`",
                        )
                    })?;
                Some(hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &bytes))
            }
        };
        Ok(Self {
            inner: Arc::new(Inner {
                primary,
                keys,
                index,
                ephemeral: false,
            }),
        })
    }

    /// A ring with one symmetric data key (a data subject's key).
    pub(crate) fn from_data_key(key: &[u8; 32]) -> Self {
        Self {
            inner: Arc::new(Inner {
                primary: "s".into(),
                keys: HashMap::from([(
                    "s".to_string(),
                    Key::Symmetric(hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, key)),
                )]),
                index: None,
                ephemeral: false,
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_config_for_tests(config: &Config) -> Self {
        Self::from_config(config).expect("encryption configuration")
    }

    /// A fresh random data key.
    pub(crate) fn random_data_key() -> Result<[u8; 32]> {
        random::<32>()
    }

    /// Seals a value (serialized as JSON) for storage under `context`, e.g.
    /// `"patients.diagnosis"` or `format!("patients.diagnosis:{id}")`. Open it
    /// with the same context.
    pub fn seal<T: Serialize + ?Sized>(&self, context: &str, value: &T) -> Result<String> {
        let bytes = serde_json::to_vec(value).map_err(Error::internal)?;
        self.seal_bytes(context, &bytes)
    }

    /// Opens a value sealed by [`seal`](Self::seal) under the same context.
    /// Fails (500, reason in the log) for another context, an altered value
    /// or a key this instance does not have.
    pub fn open<T: DeserializeOwned>(&self, context: &str, sealed: &str) -> Result<T> {
        let bytes = self.open_bytes(context, sealed)?;
        serde_json::from_slice(&bytes).map_err(|_| sealed_error("not the expected type"))
    }

    /// Seals bytes; see [`seal`](Self::seal).
    pub fn seal_bytes(&self, context: &str, plaintext: &[u8]) -> Result<String> {
        check_context(context)?;
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(Error::too_large(format!(
                "encryption: values up to {MAX_PLAINTEXT} bytes"
            )));
        }
        let id = &self.inner.primary;
        let (header, key) = match &self.inner.keys[id] {
            Key::Symmetric(prk) => {
                let salt = random::<SALT_LEN>()?;
                let mut header = vec![SYMMETRIC];
                header.extend_from_slice(&salt);
                let key = expand(prk, &[b"phurax/encryption/v1/symmetric", &salt], 32)?;
                (header, key)
            }
            Key::Hybrid {
                encapsulation,
                x25519_public,
                signing,
                verify,
                ..
            } => {
                if signing.is_none() && verify.is_some() {
                    return Err(config_error(format!(
                        "key `{id}` opens only signed values (verify_key): set its signing_key \
                         to seal with it"
                    )));
                }
                let (ciphertext, mlkem) = encapsulation
                    .encapsulate()
                    .map_err(|_| sealed_error("ML-KEM encapsulation failed"))?;
                let ephemeral = agreement::PrivateKey::generate(&agreement::X25519)
                    .map_err(|_| sealed_error("X25519 key generation failed"))?;
                let ephemeral_public = ephemeral
                    .compute_public_key()
                    .map_err(|_| sealed_error("X25519 public key failed"))?;
                let x25519 = x25519_agree(&ephemeral, x25519_public)?;
                let key = hybrid_key(
                    mlkem.as_ref(),
                    &x25519,
                    ephemeral_public.as_ref(),
                    x25519_public,
                )?;
                let mut header = vec![if signing.is_some() {
                    HYBRID_SIGNED
                } else {
                    HYBRID
                }];
                header.extend_from_slice(ephemeral_public.as_ref());
                header.extend_from_slice(ciphertext.as_ref());
                (header, key)
            }
        };
        let aad = associated_data(id, &header, context);
        let mut body = plaintext.to_vec();
        // Every value has its own key, so a fixed nonce never repeats.
        aes(&key)?
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key([0u8; 12]),
                aead::Aad::from(&aad[..]),
                &mut body,
            )
            .map_err(|_| sealed_error("AES-GCM sealing failed"))?;
        // The sender's signature covers everything the AEAD covers and the
        // ciphertext: only the holder of signing_key can make a value that
        // passes verify_key.
        let signature = match &self.inner.keys[id] {
            Key::Hybrid {
                signing: Some(pair),
                ..
            } => {
                let mut sig = vec![0u8; SIGNATURE_LEN];
                let n = pair
                    .sign(&signed_message(&aad, &body), &mut sig)
                    .map_err(|_| sealed_error("ML-DSA signing failed"))?;
                sig.truncate(n);
                Some(sig)
            }
            _ => None,
        };
        let mut out = header;
        out.extend_from_slice(&body);
        if let Some(sig) = signature {
            out.extend_from_slice(&sig);
        }
        Ok(format!("{PREFIX}.{id}.{}", B64.encode(out)))
    }

    /// Opens bytes; see [`open`](Self::open).
    pub fn open_bytes(&self, context: &str, sealed: &str) -> Result<Vec<u8>> {
        self.open_checked(context, sealed, false)
    }

    /// Opens a value this instance's operator wrapped (an Erasure subject
    /// key). It must prove who sealed it: AES values, and hybrid values of a
    /// key with `verify_key` (signature checked); a hybrid value of a key
    /// without `verify_key` is refused, whatever key id it names (anyone
    /// with the public key could have sealed it). And it opens only under a key the operator seals with here: an AES key, the
    /// primary key, or a hybrid key whose `signing_key` is configured on
    /// this instance (a hybrid primary rotated out). A hybrid key with only
    /// `verify_key` here belongs to services that seal for this instance
    /// (an intake holding its `signing_key`): its values authenticate, but
    /// such a service never wraps keys, and a key it planted would let it
    /// read what is sealed with it.
    pub(crate) fn open_bytes_wrapped(&self, context: &str, sealed: &str) -> Result<Vec<u8>> {
        let mut parts = sealed.splitn(3, '.');
        if let (Some(PREFIX), Some(id)) = (parts.next(), parts.next())
            && id != self.inner.primary
            && let Some(Key::Hybrid { signing: None, .. }) = self.inner.keys.get(id)
        {
            tracing::warn!(
                key = id,
                "encryption: a wrapped key is sealed under a key this instance never seals with"
            );
            return Err(Error::internal(std::io::Error::other(format!(
                "encryption: a wrapped subject key is sealed under key `{id}`, a hybrid key \
                 without signing_key on this instance: services that only seal for this \
                 instance hold that key and must not wrap keys (a planted key). Keys wrap under \
                 the primary key, AES keys, or hybrid keys with signing_key here; if `{id}` \
                 really was your primary, configure its signing_key again"
            ))));
        }
        self.open_checked(context, sealed, true)
    }

    /// Whether the values the primary key opens are authenticated: an AES
    /// key, or a hybrid key with `verify_key`.
    pub(crate) fn primary_authenticates(&self) -> bool {
        match &self.inner.keys[&self.inner.primary] {
            Key::Symmetric(_) => true,
            Key::Hybrid { verify, .. } => verify.is_some(),
        }
    }

    fn open_checked(&self, context: &str, sealed: &str, authenticated: bool) -> Result<Vec<u8>> {
        check_context(context)?;
        if sealed.len() > 2 * MAX_PLAINTEXT {
            return Err(sealed_error("too long"));
        }
        let mut parts = sealed.splitn(3, '.');
        let (Some(PREFIX), Some(id), Some(data)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(sealed_error("not a pxe1 value"));
        };
        let Some(key) = self.inner.keys.get(id) else {
            return Err(sealed_error("no such key id"));
        };
        let data = B64
            .decode(data)
            .map_err(|_| sealed_error("not base64url"))?;
        let mut signature = None;
        let (header_len, key) = match (key, data.first()) {
            (Key::Symmetric(prk), Some(&SYMMETRIC)) if data.len() >= 1 + SALT_LEN + TAG_LEN => {
                let salt = &data[1..1 + SALT_LEN];
                let key = expand(prk, &[b"phurax/encryption/v1/symmetric", salt], 32)?;
                (1 + SALT_LEN, key)
            }
            (
                Key::Hybrid {
                    x25519_public,
                    private,
                    verify,
                    ..
                },
                Some(&mode @ (HYBRID | HYBRID_SIGNED)),
            ) if data.len()
                >= 1 + X25519_LEN
                    + MLKEM_CT_LEN
                    + TAG_LEN
                    + if mode == HYBRID_SIGNED {
                        SIGNATURE_LEN
                    } else {
                        0
                    } =>
            {
                // With verify_key only the sender's signed values open: a
                // value anyone with the public key could seal does not.
                if let Some(public) = verify {
                    if mode != HYBRID_SIGNED {
                        return Err(sealed_error("not signed by the sender (verify_key)"));
                    }
                    signature = Some((Some(public), data.len() - SIGNATURE_LEN));
                } else if mode == HYBRID_SIGNED {
                    // Signed, but this instance has nothing to check it with.
                    signature = Some((None, data.len() - SIGNATURE_LEN));
                }
                if authenticated && verify.is_none() {
                    return Err(sealed_error(
                        "a hybrid key without verify_key does not authenticate its values",
                    ));
                }
                let Some((decapsulation, x25519_private)) = private else {
                    return Err(Error::config(format!(
                        "encryption: key `{id}` has no private_key on this instance; it can \
                         seal but not open"
                    )));
                };
                let ephemeral = &data[1..1 + X25519_LEN];
                let ciphertext = &data[1 + X25519_LEN..1 + X25519_LEN + MLKEM_CT_LEN];
                let mlkem = decapsulation
                    .decapsulate(kem::Ciphertext::from(ciphertext))
                    .map_err(|_| sealed_error("ML-KEM decapsulation failed"))?;
                let x25519 = x25519_agree(x25519_private, ephemeral)?;
                let key = hybrid_key(mlkem.as_ref(), &x25519, ephemeral, x25519_public)?;
                (1 + X25519_LEN + MLKEM_CT_LEN, key)
            }
            _ => return Err(sealed_error("mode does not match the key, or too short")),
        };
        let (header, rest) = data.split_at(header_len);
        let aad = associated_data(id, header, context);
        let body = match signature {
            Some((public, at)) => {
                let (body, sig) = rest.split_at(at - header_len);
                if let Some(public) = public
                    && UnparsedPublicKey::new(&ML_DSA_65, public)
                        .verify(&signed_message(&aad, body), sig)
                        .is_err()
                {
                    return Err(sealed_error("the sender's signature does not verify"));
                }
                body
            }
            None => rest,
        };
        let mut body = body.to_vec();
        let plain = aes(&key)?
            .open_in_place(
                aead::Nonce::assume_unique_for_key([0u8; 12]),
                aead::Aad::from(&aad[..]),
                &mut body,
            )
            .map_err(|_| sealed_error("authentication failed"))?;
        Ok(plain.to_vec())
    }

    /// Whether a sealed value uses a key other than the primary one: open
    /// and seal it again (or call [`reseal`](Self::reseal)) to rotate.
    pub fn needs_reseal(&self, sealed: &str) -> bool {
        let mut parts = sealed.splitn(3, '.');
        !(parts.next() == Some(PREFIX) && parts.next() == Some(self.inner.primary.as_str()))
    }

    /// Opens a value and seals it with the primary key; `None` when it
    /// already uses the primary key.
    ///
    /// When the primary key authenticates its values (AES, or hybrid with
    /// `verify_key`), a value of a hybrid key without `verify_key` is
    /// refused: anyone with that public key (a database writer) could have
    /// sealed it, and resealing would make it pass the new key's checks for
    /// good. Use [`reseal_unverified`](Self::reseal_unverified) for values
    /// you vouch for.
    pub fn reseal(&self, context: &str, sealed: &str) -> Result<Option<String>> {
        if !self.needs_reseal(sealed) {
            return Ok(None);
        }
        let plain = if self.primary_authenticates() {
            self.open_checked(context, sealed, true).map_err(|e| {
                if self.names_unverified_key(sealed) {
                    Error::internal(std::io::Error::other(
                        "encryption: reseal refuses a value of a hybrid key without verify_key \
                         (anyone with its public key could have sealed it); call \
                         reseal_unverified for values you know your services sealed",
                    ))
                } else {
                    e
                }
            })?
        } else {
            self.open_bytes(context, sealed)?
        };
        self.seal_bytes(context, &plain).map(Some)
    }

    /// Like [`reseal`](Self::reseal), but also moves values of a hybrid key
    /// without `verify_key` to an authenticated primary key. The new value
    /// passes the new key's checks whoever sealed the old one: run it only
    /// over values that nobody but your services could have written (for
    /// example a copy of the table taken before writers could reach it).
    pub fn reseal_unverified(&self, context: &str, sealed: &str) -> Result<Option<String>> {
        if !self.needs_reseal(sealed) {
            return Ok(None);
        }
        let plain = self.open_bytes(context, sealed)?;
        self.seal_bytes(context, &plain).map(Some)
    }

    /// Whether a sealed value names a configured hybrid key without
    /// `verify_key`.
    fn names_unverified_key(&self, sealed: &str) -> bool {
        let mut parts = sealed.splitn(3, '.');
        parts.next() == Some(PREFIX)
            && parts
                .next()
                .and_then(|id| self.inner.keys.get(id))
                .is_some_and(|k| matches!(k, Key::Hybrid { verify: None, .. }))
    }

    /// A keyed hash of a value for equality lookups on sealed columns
    /// (`WHERE email_index = ?`): the same value and context always give the
    /// same index, nothing else can be learned without `[encryption]
    /// index_key`. It reveals which rows are equal; use it only for columns
    /// that must be searched.
    pub fn blind_index<T: Serialize + ?Sized>(&self, context: &str, value: &T) -> Result<String> {
        check_context(context)?;
        let Some(index) = &self.inner.index else {
            return Err(config_error(
                "blind_index needs [encryption] index_key (PHURAX_ENCRYPTION__INDEX_KEY): \
                 `cargo-phurax encryption-key --index`",
            ));
        };
        let key = expand(
            index,
            &[b"phurax/encryption/v1/index", context.as_bytes()],
            32,
        )?;
        let bytes = serde_json::to_vec(value).map_err(Error::internal)?;
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key), &bytes);
        Ok(B64.encode(tag.as_ref()))
    }

    /// Whether this instance holds the private part of every hybrid key
    /// (symmetric keys always open).
    pub fn can_open(&self) -> bool {
        self.inner.keys.values().all(|k| match k {
            Key::Symmetric(_) => true,
            Key::Hybrid { private, .. } => private.is_some(),
        })
    }

    /// Whether the keys exist only for this run (dev and test without
    /// `[encryption.keys]`).
    pub fn is_ephemeral(&self) -> bool {
        self.inner.ephemeral
    }

    /// The kinds of the configured keys, for the crypto inventory.
    pub(crate) fn kinds(config: &Config) -> (bool, bool, bool) {
        let cfg: EncryptionConfig = config.get_section("encryption").unwrap_or_default();
        let symmetric = cfg.keys.is_empty() || cfg.keys.values().any(|k| k.key.is_some());
        let hybrid = cfg.keys.values().any(|k| k.public_key.is_some());
        (symmetric, hybrid, cfg.index_key.is_some())
    }
}

fn hybrid_private(
    id: &str,
    private: &[u8],
    public: &[u8],
) -> Result<(kem::DecapsulationKey, agreement::PrivateKey)> {
    let mismatch = || {
        config_error(format!(
            "encryption.keys.{id}.private_key does not belong to its public_key"
        ))
    };
    let (dk, x) = private.split_at(MLKEM_DK_LEN);
    let decapsulation = kem::DecapsulationKey::new(&kem::ML_KEM_768, dk)
        .map_err(|_| config_error(format!("encryption.keys.{id}.private_key is not valid")))?;
    let x25519 = agreement::PrivateKey::from_private_key(&agreement::X25519, x)
        .map_err(|_| config_error(format!("encryption.keys.{id}.private_key is not valid")))?;
    // FIPS 203: dk = dk_PKE (1152) ‖ ek (1184) ‖ H(ek) ‖ z.
    let ek = &dk[1152..1152 + MLKEM_EK_LEN];
    let xp = x25519.compute_public_key().map_err(|_| mismatch())?;
    if ek != &public[..MLKEM_EK_LEN] || xp.as_ref() != &public[MLKEM_EK_LEN..] {
        return Err(mismatch());
    }
    Ok((decapsulation, x25519))
}

/// What the sender signs: the associated data (format, key id, header,
/// context) and the ciphertext with its tag.
fn signed_message(aad: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + aad.len() + body.len() + 8);
    m.extend_from_slice(b"phurax/encryption/v1/sender\0");
    m.extend_from_slice(&(aad.len() as u64).to_be_bytes());
    m.extend_from_slice(aad);
    m.extend_from_slice(body);
    m
}

/// The sender keys of a hybrid key: `signing_key` (ML-DSA-65 seed) and
/// `verify_key` (its public key); both given, they must belong together.
fn sender_keys(id: &str, k: &KeyConfig) -> Result<(Option<PqdsaKeyPair>, Option<Vec<u8>>)> {
    let signing = match &k.signing_key {
        None => None,
        Some(seed) => {
            let seed = decode_key(id, "signing_key", seed, SIGNING_SEED_LEN)?;
            Some(
                PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).map_err(|_| {
                    config_error(format!("encryption.keys.{id}.signing_key is not valid"))
                })?,
            )
        }
    };
    let verify = match &k.verify_key {
        None => None,
        Some(public) => Some(decode_key(id, "verify_key", public, VERIFY_KEY_LEN)?),
    };
    if let (Some(pair), Some(public)) = (&signing, &verify)
        && pair.public_key().as_ref() != public.as_slice()
    {
        return Err(config_error(format!(
            "encryption.keys.{id}.signing_key does not belong to its verify_key"
        )));
    }
    Ok((signing, verify))
}

/// A new sender key pair for a hybrid key, base64url:
/// `(signing_key, verify_key)`.
pub fn generate_signing_key() -> Result<(String, String)> {
    let seed = random::<SIGNING_SEED_LEN>()?;
    let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed)
        .map_err(|_| Error::internal(std::io::Error::other("encryption: key generation failed")))?;
    Ok((B64.encode(seed), B64.encode(pair.public_key().as_ref())))
}

/// A new key, base64url: 32 random bytes for `key`, or a hybrid
/// `(public_key, private_key)` pair. `cargo-phurax encryption-key` prints the
/// same.
pub fn generate_key() -> Result<String> {
    Ok(B64.encode(random::<32>()?))
}

/// A new hybrid key pair, base64url: `(public_key, private_key)`.
pub fn generate_key_pair() -> Result<(String, String)> {
    let fail = |_| Error::internal(std::io::Error::other("encryption: key generation failed"));
    let dk = kem::DecapsulationKey::generate(&kem::ML_KEM_768).map_err(fail)?;
    let ek = dk
        .encapsulation_key()
        .and_then(|k| k.key_bytes())
        .map_err(fail)?;
    let dk = dk.key_bytes().map_err(fail)?;
    let x = agreement::PrivateKey::generate(&agreement::X25519).map_err(fail)?;
    let xp = x.compute_public_key().map_err(fail)?;
    let xs: Curve25519SeedBin<'_> = x.as_be_bytes().map_err(fail)?;
    let public = [ek.as_ref(), xp.as_ref()].concat();
    let private = [dk.as_ref(), xs.as_ref()].concat();
    Ok((B64.encode(public), B64.encode(private)))
}

/// Builds the `Encryption` at start, so a key mistake stops the
/// application instead of the first request.
#[derive(Default)]
pub(crate) struct EncryptionExtension;

#[async_trait::async_trait]
impl phurax_core::Extension for EncryptionExtension {
    fn name(&self) -> &'static str {
        "encryption"
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        let encryption = container.get::<Encryption>().await?;
        if encryption.is_ephemeral() {
            tracing::warn!(
                "encryption: no [encryption.keys], using a key for this run only (dev/test)"
            );
        } else if !encryption.can_open() {
            tracing::info!("encryption: this instance seals but cannot open (no private_key)");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    fn with(toml: &str, profile: Profile) -> Result<Encryption> {
        Encryption::from_config(&Config::from_toml_str(toml, profile).unwrap())
    }

    fn symmetric(id: &str) -> String {
        format!(
            "[encryption.keys.{id}]\nkey = \"{}\"\n",
            generate_key().unwrap()
        )
    }

    #[derive(Serialize, serde::Deserialize, PartialEq, Debug)]
    struct Card {
        number: String,
        holder: String,
    }

    #[test]
    fn symmetric_round_trip_and_context_binding() {
        let enc = with(&symmetric("k1"), Profile::Prod).unwrap();
        let card = Card {
            number: "4111 1111 1111 1111".into(),
            holder: "A. Person".into(),
        };
        let sealed = enc.seal("cards.data:7", &card).unwrap();
        assert!(sealed.starts_with("pxe1.k1."), "{sealed}");
        assert!(!sealed.contains("4111"));
        assert_eq!(enc.open::<Card>("cards.data:7", &sealed).unwrap(), card);
        // Same value, new ciphertext.
        assert_ne!(enc.seal("cards.data:7", &card).unwrap(), sealed);
        // Copied to another row or column: does not open.
        assert!(enc.open::<Card>("cards.data:8", &sealed).is_err());
        assert!(enc.open::<Card>("users.notes:7", &sealed).is_err());
    }

    #[test]
    fn altered_values_do_not_open() {
        let enc = with(&symmetric("k1"), Profile::Prod).unwrap();
        let sealed = enc.seal("c", "secret").unwrap();
        let data = B64.decode(sealed.rsplit('.').next().unwrap()).unwrap();
        for i in [0, 1, 20, data.len() - 1] {
            let mut d = data.clone();
            d[i] ^= 1;
            let forged = format!("pxe1.k1.{}", B64.encode(&d));
            assert!(enc.open::<String>("c", &forged).is_err(), "byte {i}");
        }
        let short = format!("pxe1.k1.{}", B64.encode(&data[..20]));
        assert!(enc.open::<String>("c", &short).is_err());
        for bad in [
            "",
            "pxe1",
            "pxe1.k1",
            "pxe2.k1.AAAA",
            "pxe1.k1.!!",
            "pxe1.k9.AAAA",
        ] {
            assert!(enc.open::<String>("c", bad).is_err(), "{bad}");
        }
        let err = enc.open::<String>("c", "pxe1.k9.AAAA").unwrap_err();
        assert_eq!(err.status().as_u16(), 500);
    }

    #[test]
    fn hybrid_keys_and_encrypt_only_instances() {
        let (public, private) = generate_key_pair().unwrap();
        let full = with(
            &format!(
                "[encryption.keys.pq1]\npublic_key = \"{public}\"\nprivate_key = \"{private}\"\n"
            ),
            Profile::Prod,
        )
        .unwrap();
        let intake = with(
            &format!("[encryption.keys.pq1]\npublic_key = \"{public}\"\n"),
            Profile::Prod,
        )
        .unwrap();
        assert!(full.can_open() && !intake.can_open());
        let sealed = intake.seal("patients.diagnosis:1", "J45.0").unwrap();
        assert!(
            sealed.len() > 1500,
            "carries the key exchange: {}",
            sealed.len()
        );
        assert_eq!(
            full.open::<String>("patients.diagnosis:1", &sealed)
                .unwrap(),
            "J45.0"
        );
        let err = intake
            .open::<String>("patients.diagnosis:1", &sealed)
            .unwrap_err();
        assert_eq!(err.status().as_u16(), 500);
        assert!(
            full.open::<String>("patients.diagnosis:2", &sealed)
                .is_err()
        );
        // Altering the ML-KEM ciphertext or the X25519 key breaks it.
        let data = B64.decode(sealed.rsplit('.').next().unwrap()).unwrap();
        for i in [1, 1 + X25519_LEN, 1 + X25519_LEN + MLKEM_CT_LEN - 1] {
            let mut d = data.clone();
            d[i] ^= 1;
            let forged = format!("pxe1.pq1.{}", B64.encode(&d));
            assert!(
                full.open::<String>("patients.diagnosis:1", &forged)
                    .is_err()
            );
        }
    }

    /// With a sender key pair, the back office opens only values the
    /// holder of `signing_key` sealed: a value sealed with the public key
    /// alone (what a database writer can do) is refused.
    #[test]
    fn hybrid_values_with_a_sender_key_open_only_when_signed() {
        let (public, private) = generate_key_pair().unwrap();
        let (signing, verify) = generate_signing_key().unwrap();
        let (other_signing, _) = generate_signing_key().unwrap();
        let key = |extra: &str| {
            with(
                &format!("[encryption.keys.pq1]\npublic_key = \"{public}\"\n{extra}"),
                Profile::Prod,
            )
            .unwrap()
        };
        let back_office = key(&format!(
            "private_key = \"{private}\"\nverify_key = \"{verify}\"\n"
        ));
        let intake = key(&format!("signing_key = \"{signing}\"\n"));
        let writer = key("");
        let impostor = key(&format!("signing_key = \"{other_signing}\"\n"));
        let ctx = "patients.diagnosis:1";

        // Positive: the intake's value opens.
        let sealed = intake.seal(ctx, "J45.0").unwrap();
        assert_eq!(back_office.open::<String>(ctx, &sealed).unwrap(), "J45.0");
        // Context binding still holds for signed values.
        assert!(
            back_office
                .open::<String>("patients.diagnosis:2", &sealed)
                .is_err()
        );

        // A value sealed with the public key only is refused.
        let planted = writer.seal(ctx, "MARKER").unwrap();
        assert!(back_office.open::<String>(ctx, &planted).is_err());
        // So is one signed with another sender key.
        let planted = impostor.seal(ctx, "MARKER").unwrap();
        assert!(back_office.open::<String>(ctx, &planted).is_err());

        let data = B64.decode(sealed.rsplit('.').next().unwrap()).unwrap();
        let forged = |d: &[u8]| format!("pxe1.pq1.{}", B64.encode(d));
        // An altered signature, header or ciphertext is refused.
        for i in [0, 1, data.len() - SIGNATURE_LEN - 1, data.len() - 1] {
            let mut d = data.clone();
            d[i] ^= 1;
            assert!(
                back_office.open::<String>(ctx, &forged(&d)).is_err(),
                "byte {i}"
            );
        }
        // Stripping the signature (and relabelling the mode) does not help.
        let mut stripped = data[..data.len() - SIGNATURE_LEN].to_vec();
        assert!(back_office.open::<String>(ctx, &forged(&stripped)).is_err());
        stripped[0] = HYBRID;
        assert!(back_office.open::<String>(ctx, &forged(&stripped)).is_err());

        // Without verify_key (keys configured before), signed and unsigned
        // values open as before.
        let legacy = key(&format!("private_key = \"{private}\"\n"));
        assert_eq!(legacy.open::<String>(ctx, &sealed).unwrap(), "J45.0");
        assert_eq!(
            legacy
                .open::<String>(ctx, &writer.seal(ctx, "x").unwrap())
                .unwrap(),
            "x"
        );

        // An instance that requires signatures cannot seal without signing.
        let e = back_office.seal(ctx, "x").unwrap_err().to_string();
        assert!(e.contains("signing_key"), "{e}");
        // With both, it seals values it opens itself (reseal).
        let both = key(&format!(
            "private_key = \"{private}\"\nsigning_key = \"{signing}\"\nverify_key = \"{verify}\"\n"
        ));
        let resealed = both.seal(ctx, "y").unwrap();
        assert_eq!(back_office.open::<String>(ctx, &resealed).unwrap(), "y");
    }

    /// K71: a hybrid key without verify_key next to an authenticating
    /// primary would open values a database writer sealed with its public
    /// key in columns the primary protects: the start fails, unless the key
    /// is in an explicit migration window.
    #[test]
    fn an_unauthenticating_key_next_to_an_authenticating_primary_stops_the_start() {
        let (public, private) = generate_key_pair().unwrap();
        let (signing, verify) = generate_signing_key().unwrap();
        let legacy = format!(
            "[encryption.keys.legacy]\npublic_key = \"{public}\"\nprivate_key = \"{private}\"\n"
        );
        for primary in [
            symmetric("main"),
            format!(
                "[encryption.keys.main]\npublic_key = \"{public}\"\nprivate_key = \"{private}\"\n\
                 signing_key = \"{signing}\"\nverify_key = \"{verify}\"\n"
            ),
        ] {
            let toml = format!("[encryption]\nprimary = \"main\"\n{primary}{legacy}");
            let e = with(&toml, Profile::Prod)
                .err()
                .expect("refused")
                .to_string();
            assert!(e.contains("encryption.keys.legacy.allow_unsigned"), "{e}");
            assert!(e.contains("verify_key"), "{e}");
            // The migration window opens them, explicitly.
            let open = with(&format!("{toml}allow_unsigned = true\n"), Profile::Prod).unwrap();
            let writer = with(
                &format!("[encryption.keys.legacy]\npublic_key = \"{public}\"\n"),
                Profile::Prod,
            )
            .unwrap();
            let planted = writer.seal("c", "MARKER").unwrap();
            assert_eq!(open.open::<String>("c", &planted).unwrap(), "MARKER");
        }
        // An unauthenticating primary has nothing to protect: as before.
        let toml = format!(
            "[encryption]\nprimary = \"legacy\"\n{legacy}{}",
            symmetric("sym")
        );
        assert!(with(&toml, Profile::Prod).is_ok());
        // The opt-out only fits such keys.
        let e = with(
            &format!("{}allow_unsigned = true\n", symmetric("k1")),
            Profile::Prod,
        )
        .err()
        .expect("refused")
        .to_string();
        assert!(e.contains("allow_unsigned"), "{e}");
    }

    #[test]
    fn sender_key_mistakes_stop_the_start() {
        let (public, _) = generate_key_pair().unwrap();
        let (signing, _) = generate_signing_key().unwrap();
        let (_, other_verify) = generate_signing_key().unwrap();
        let err = |toml: String| match with(&toml, Profile::Prod) {
            Ok(_) => panic!("accepted {toml}"),
            Err(e) => e.to_string(),
        };
        let e = err(format!(
            "[encryption.keys.pq1]\npublic_key = \"{public}\"\nsigning_key = \"{signing}\"\n\
             verify_key = \"{other_verify}\"\n"
        ));
        assert!(e.contains("does not belong"), "{e}");
        let e = err(format!(
            "[encryption.keys.k1]\nkey = \"{}\"\nverify_key = \"{other_verify}\"\n",
            generate_key().unwrap()
        ));
        assert!(e.contains("hybrid"), "{e}");
        let e = err(format!(
            "[encryption.keys.pq1]\npublic_key = \"{public}\"\nverify_key = \"AAAA\"\n"
        ));
        assert!(e.contains("verify_key"), "{e}");
    }

    #[test]
    fn a_value_of_one_kind_of_key_does_not_open_under_another() {
        let (public, private) = generate_key_pair().unwrap();
        let toml = format!(
            "[encryption]\nprimary = \"pq\"\n{}[encryption.keys.pq]\npublic_key = \"{public}\"\n\
             private_key = \"{private}\"\n",
            symmetric("sym")
        );
        let enc = with(&toml, Profile::Prod).unwrap();
        let hybrid = enc.seal("c", "x").unwrap();
        // Same bytes under the other key id: mode and id are bound.
        let relabelled = hybrid.replacen("pxe1.pq.", "pxe1.sym.", 1);
        assert!(enc.open::<String>("c", &relabelled).is_err());
    }

    #[test]
    fn rotation() {
        let (k1, k2) = (symmetric("k1"), symmetric("k2"));
        let old = with(&k1, Profile::Prod).unwrap();
        let sealed = old.seal("c", &42).unwrap();
        let both = with(
            &format!("[encryption]\nprimary = \"k2\"\n{k1}{k2}"),
            Profile::Prod,
        )
        .unwrap();
        assert!(both.needs_reseal(&sealed));
        let fresh = both.reseal("c", &sealed).unwrap().unwrap();
        assert!(fresh.starts_with("pxe1.k2.") && !both.needs_reseal(&fresh));
        assert_eq!(both.reseal("c", &fresh).unwrap(), None);
        assert_eq!(both.open::<i32>("c", &fresh).unwrap(), 42);
    }

    /// Rotating from a hybrid key without `verify_key` to an authenticated
    /// key: `reseal` must not turn a value a database writer sealed with the
    /// old public key into one that passes the new key's checks.
    #[test]
    fn reseal_does_not_authenticate_unverified_values() {
        let (public, private) = generate_key_pair().unwrap();
        let (signing, verify) = generate_signing_key().unwrap();
        let (public2, private2) = generate_key_pair().unwrap();
        // Opening unsigned values next to an authenticating primary is an
        // explicit migration window.
        let old = format!(
            "[encryption.keys.old]\npublic_key = \"{public}\"\nprivate_key = \"{private}\"\n\
             allow_unsigned = true\n"
        );
        let writer = with(
            &format!("[encryption.keys.old]\npublic_key = \"{public}\"\n"),
            Profile::Prod,
        )
        .unwrap();
        let planted = writer.seal("c", "MARKER").unwrap();
        for target in [
            format!(
                "[encryption.keys.new]\npublic_key = \"{public2}\"\nprivate_key = \"{private2}\"\n\
                 signing_key = \"{signing}\"\nverify_key = \"{verify}\"\n"
            ),
            symmetric("new"),
        ] {
            let both = with(
                &format!("[encryption]\nprimary = \"new\"\n{old}{target}"),
                Profile::Prod,
            )
            .unwrap();
            let e = both.reseal("c", &planted).unwrap_err().to_string();
            assert!(e.contains("reseal_unverified"), "{e}");
            // The operator vouches for the old values: explicit opt-in.
            let fresh = both.reseal_unverified("c", &planted).unwrap().unwrap();
            assert!(fresh.starts_with("pxe1.new."));
            assert_eq!(both.open::<String>("c", &fresh).unwrap(), "MARKER");
        }
        // Into another key without verify_key nothing is gained: allowed.
        let unverified = with(
            &format!(
                "[encryption]\nprimary = \"new\"\n{old}[encryption.keys.new]\n\
                 public_key = \"{public2}\"\nprivate_key = \"{private2}\"\n"
            ),
            Profile::Prod,
        )
        .unwrap();
        assert!(unverified.reseal("c", &planted).unwrap().is_some());
    }

    #[test]
    fn blind_index() {
        let index = generate_key().unwrap();
        let toml = format!("[encryption]\nindex_key = \"{index}\"\n{}", symmetric("k1"));
        let enc = with(&toml, Profile::Prod).unwrap();
        let a = enc.blind_index("users.email", "a@example.com").unwrap();
        assert_eq!(a, enc.blind_index("users.email", "a@example.com").unwrap());
        assert_ne!(a, enc.blind_index("users.email", "b@example.com").unwrap());
        assert_ne!(a, enc.blind_index("admins.email", "a@example.com").unwrap());
        let other = with(
            &format!(
                "[encryption]\nindex_key = \"{}\"\n{}",
                generate_key().unwrap(),
                symmetric("k1")
            ),
            Profile::Prod,
        )
        .unwrap();
        assert_ne!(
            a,
            other.blind_index("users.email", "a@example.com").unwrap()
        );
        let none = with(&symmetric("k1"), Profile::Prod).unwrap();
        let err = none.blind_index("users.email", "a").unwrap_err();
        assert!(err.to_string().contains("index_key"), "{err}");
    }

    #[test]
    fn configuration_mistakes_stop_the_start() {
        let err = |toml: &str| match with(toml, Profile::Prod) {
            Ok(_) => panic!("accepted: {toml}"),
            Err(e) => e.to_string(),
        };
        assert!(err("").contains("cargo-phurax encryption-key"));
        assert!(err("[encryption.keys.k1]\nkey = \"abc\"\n").contains("not 32"));
        assert!(err("[encryption.keys.K1]\nkey = \"abc\"\n").contains("lowercase"));
        assert!(err("[encryption.keys.k1]\n").contains("either"));
        let (public, _) = generate_key_pair().unwrap();
        let (_, other_private) = generate_key_pair().unwrap();
        let mixed = format!(
            "[encryption.keys.k1]\npublic_key = \"{public}\"\nprivate_key = \"{other_private}\"\n"
        );
        assert!(err(&mixed).contains("does not belong"));
        let two = format!("{}{}", symmetric("a"), symmetric("b"));
        assert!(err(&two).contains("primary"));
        assert!(
            err(&format!("[encryption]\nprimary = \"c\"\n{two}"))
                .contains("no [encryption.keys.c]")
        );
        // Dev and test work without keys, for this run only.
        let dev = with("", Profile::Dev).unwrap();
        assert!(dev.is_ephemeral());
        let sealed = dev.seal("c", "x").unwrap();
        assert_eq!(dev.open::<String>("c", &sealed).unwrap(), "x");
        assert!(dev.blind_index("c", "x").is_ok());
    }

    /// Values stored by earlier versions keep opening.
    #[test]
    fn format_is_stable() {
        let key = B64.encode([7u8; 32]);
        let enc = with(
            &format!("[encryption.keys.k1]\nkey = \"{key}\"\n"),
            Profile::Prod,
        )
        .unwrap();
        let stored = "pxe1.k1.ARgPu_mq2b2lBijNrf4OqNoo7UH9-kiPY6JfeGJCBrqBtEQb1uteN-Luw9gtioH4FS72WxLYJlq320cB014";
        assert_eq!(
            enc.open::<String>("users.ssn:1", stored).unwrap(),
            "078-05-1120"
        );
    }

    #[test]
    fn limits() {
        let enc = with(&symmetric("k1"), Profile::Prod).unwrap();
        assert_eq!(enc.seal("", "x").unwrap_err().status().as_u16(), 400);
        assert_eq!(
            enc.seal(&"c".repeat(300), "x")
                .unwrap_err()
                .status()
                .as_u16(),
            400
        );
        let big = vec![0u8; MAX_PLAINTEXT + 1];
        assert_eq!(
            enc.seal_bytes("c", &big).unwrap_err().status().as_u16(),
            413
        );
    }
}

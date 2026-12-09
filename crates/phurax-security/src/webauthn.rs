//! The WebAuthn checks behind passkeys: a small, strict CBOR reader, COSE
//! public keys, authenticator data, client data and assertion signatures.
//! No I/O here; [`crate::passkeys`] keeps credentials and challenges.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Why a ceremony was refused (logged, never sent to the client).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refused(pub &'static str);

type R<T> = Result<T, Refused>;

// ------------------------------------------------------------------- CBOR

/// A CBOR value, as far as WebAuthn uses CBOR.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Cbor {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    fn get(&self, key: &Cbor) -> Option<&Cbor> {
        match self {
            Cbor::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn int_key(&self, key: i128) -> Option<&Cbor> {
        self.get(&Cbor::Int(key))
    }
    fn text_key(&self, key: &str) -> Option<&Cbor> {
        self.get(&Cbor::Text(key.into()))
    }
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(b) => Some(b),
            _ => None,
        }
    }
    fn int(&self) -> Option<i128> {
        match self {
            Cbor::Int(i) => Some(*i),
            _ => None,
        }
    }
}

const MAX_DEPTH: usize = 8;
const MAX_ITEMS: u64 = 256;

/// Reads one CBOR item from `data`; returns it and the bytes after it.
/// Definite lengths only, at most [`MAX_DEPTH`] levels and [`MAX_ITEMS`]
/// entries per array or map, no tags, no floats.
pub(crate) fn cbor(data: &[u8]) -> R<(Cbor, &[u8])> {
    read(data, 0)
}

fn read(data: &[u8], depth: usize) -> R<(Cbor, &[u8])> {
    let bad = Refused("malformed CBOR");
    if depth > MAX_DEPTH {
        return Err(Refused("CBOR nested too deeply"));
    }
    let (&first, rest) = data.split_first().ok_or(Refused("CBOR ends early"))?;
    let major = first >> 5;
    let info = first & 0x1f;
    let (arg, rest) = match info {
        0..=23 => (u64::from(info), rest),
        24..=27 => {
            let n = 1usize << (info - 24);
            if rest.len() < n {
                return Err(Refused("CBOR ends early"));
            }
            let mut v = 0u64;
            for b in &rest[..n] {
                v = (v << 8) | u64::from(*b);
            }
            (v, &rest[n..])
        }
        // Indefinite lengths and reserved values.
        _ => return Err(bad),
    };
    match major {
        0 => Ok((Cbor::Int(i128::from(arg)), rest)),
        1 => Ok((Cbor::Int(-1 - i128::from(arg)), rest)),
        2 | 3 => {
            let n = usize::try_from(arg).map_err(|_| Refused("CBOR ends early"))?;
            if rest.len() < n {
                return Err(Refused("CBOR ends early"));
            }
            let (bytes, rest) = rest.split_at(n);
            if major == 2 {
                Ok((Cbor::Bytes(bytes.to_vec()), rest))
            } else {
                let text = std::str::from_utf8(bytes).map_err(|_| bad)?;
                Ok((Cbor::Text(text.to_string()), rest))
            }
        }
        4 => {
            if arg > MAX_ITEMS {
                return Err(Refused("CBOR array too long"));
            }
            let mut items = Vec::new();
            let mut rest = rest;
            for _ in 0..arg {
                let (item, r) = read(rest, depth + 1)?;
                items.push(item);
                rest = r;
            }
            Ok((Cbor::Array(items), rest))
        }
        5 => {
            if arg > MAX_ITEMS {
                return Err(Refused("CBOR map too long"));
            }
            let mut entries: Vec<(Cbor, Cbor)> = Vec::new();
            let mut rest = rest;
            for _ in 0..arg {
                let (k, r) = read(rest, depth + 1)?;
                let (v, r) = read(r, depth + 1)?;
                if entries.iter().any(|(e, _)| *e == k) {
                    return Err(Refused("CBOR map with a duplicate key"));
                }
                entries.push((k, v));
                rest = r;
            }
            Ok((Cbor::Map(entries), rest))
        }
        7 => match info {
            20 => Ok((Cbor::Bool(false), rest)),
            21 => Ok((Cbor::Bool(true), rest)),
            22 => Ok((Cbor::Null, rest)),
            _ => Err(bad),
        },
        // Tags (6) are not used by WebAuthn.
        _ => Err(bad),
    }
}

// -------------------------------------------------------------- COSE keys

/// A credential public key, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "alg")]
pub(crate) enum PublicKey {
    /// COSE -7: ECDSA P-256 with SHA-256; the uncompressed point.
    Es256 { point: Vec<u8> },
    /// COSE -8: Ed25519.
    EdDsa { key: Vec<u8> },
    /// COSE -257: RSASSA-PKCS1-v1_5 with SHA-256, at least 2048 bits.
    Rs256 { n: Vec<u8>, e: Vec<u8> },
}

/// The COSE algorithms offered, most preferred first.
pub(crate) const ALGORITHMS: [i64; 3] = [-7, -8, -257];

fn cose_key(key: &Cbor) -> R<PublicKey> {
    let bad = Refused("unsupported or malformed credential public key");
    let kty = key.int_key(1).and_then(Cbor::int).ok_or(bad)?;
    let alg = key.int_key(3).and_then(Cbor::int).ok_or(bad)?;
    let bytes = |label: i128| key.int_key(label).and_then(Cbor::bytes).ok_or(bad);
    match (kty, alg) {
        // EC2, ES256, P-256.
        (2, -7) => {
            if key.int_key(-1).and_then(Cbor::int) != Some(1) {
                return Err(bad);
            }
            let (x, y) = (bytes(-2)?, bytes(-3)?);
            if x.len() != 32 || y.len() != 32 {
                return Err(bad);
            }
            let mut point = vec![4u8];
            point.extend_from_slice(x);
            point.extend_from_slice(y);
            Ok(PublicKey::Es256 { point })
        }
        // OKP, EdDSA, Ed25519.
        (1, -8) => {
            if key.int_key(-1).and_then(Cbor::int) != Some(6) {
                return Err(bad);
            }
            let x = bytes(-2)?;
            if x.len() != 32 {
                return Err(bad);
            }
            Ok(PublicKey::EdDsa { key: x.to_vec() })
        }
        // RSA, RS256.
        (3, -257) => {
            let (n, e) = (bytes(-1)?, bytes(-2)?);
            if n.len() < 256 || n.len() > 1024 || e.is_empty() || e.len() > 8 {
                return Err(Refused("RSA keys need 2048 to 8192 bits"));
            }
            Ok(PublicKey::Rs256 {
                n: n.to_vec(),
                e: e.to_vec(),
            })
        }
        _ => Err(bad),
    }
}

impl PublicKey {
    /// Checks `signature` over `message`.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            PublicKey::Es256 { point } => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
                .verify(message, signature)
                .is_ok(),
            PublicKey::EdDsa { key } => UnparsedPublicKey::new(&ED25519, key)
                .verify(message, signature)
                .is_ok(),
            PublicKey::Rs256 { n, e } => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .is_ok(),
        }
    }
}

// ----------------------------------------------------- authenticator data

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// Authenticator data: what the authenticator signed about itself.
#[derive(Debug)]
pub(crate) struct AuthData {
    pub sign_count: u32,
    /// Credential id and public key (registration only).
    pub credential: Option<(Vec<u8>, PublicKey)>,
}

/// Parses and checks authenticator data for `rp_id`: the RP id hash, user
/// presence, user verification if `uv_required`.
pub(crate) fn auth_data(data: &[u8], rp_id: &str, uv_required: bool) -> R<AuthData> {
    if data.len() < 37 {
        return Err(Refused("authenticator data too short"));
    }
    if data[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err(Refused("authenticator data for another relying party"));
    }
    let flags = data[32];
    if flags & FLAG_UP == 0 {
        return Err(Refused("user not present"));
    }
    if uv_required && flags & FLAG_UV == 0 {
        return Err(Refused("user not verified"));
    }
    let sign_count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    let mut rest = &data[37..];
    let credential = if flags & FLAG_AT != 0 {
        if rest.len() < 18 {
            return Err(Refused("attested credential data too short"));
        }
        let len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        rest = &rest[18..];
        if len == 0 || len > 1023 || rest.len() < len {
            return Err(Refused("invalid credential id"));
        }
        let (id, after) = rest.split_at(len);
        let (key, after) = cbor(after)?;
        rest = after;
        Some((id.to_vec(), cose_key(&key)?))
    } else {
        None
    };
    if flags & FLAG_ED != 0 {
        let (_, after) = cbor(rest)?;
        rest = after;
    }
    if !rest.is_empty() {
        return Err(Refused("trailing bytes in authenticator data"));
    }
    Ok(AuthData {
        sign_count,
        credential,
    })
}

// ------------------------------------------------------------ client data

/// Checks `clientDataJSON`: the ceremony `kind` (`webauthn.create` /
/// `webauthn.get`), an allowed origin, no cross-origin iframe. Returns the
/// challenge it names.
pub(crate) fn client_data(json: &[u8], kind: &str, origins: &[String]) -> R<String> {
    #[derive(Deserialize)]
    struct ClientData {
        #[serde(rename = "type")]
        kind: String,
        challenge: String,
        origin: String,
        #[serde(default, rename = "crossOrigin")]
        cross_origin: bool,
    }
    let c: ClientData =
        serde_json::from_slice(json).map_err(|_| Refused("malformed client data"))?;
    if c.kind != kind {
        return Err(Refused("client data for another ceremony"));
    }
    if !origins.contains(&c.origin) {
        return Err(Refused("client data from an origin that is not allowed"));
    }
    if c.cross_origin {
        return Err(Refused("cross-origin ceremony"));
    }
    Ok(c.challenge)
}

/// The registration response's attestation object: its authenticator data.
/// The attestation statement is not trusted (`attestation: "none"`).
pub(crate) fn attestation_auth_data(object: &[u8]) -> R<Vec<u8>> {
    let (obj, rest) = cbor(object)?;
    if !rest.is_empty() {
        return Err(Refused("trailing bytes in the attestation object"));
    }
    obj.text_key("fmt")
        .ok_or(Refused("attestation without fmt"))?;
    obj.text_key("authData")
        .and_then(Cbor::bytes)
        .map(<[u8]>::to_vec)
        .ok_or(Refused("attestation without authenticator data"))
}

/// Base64url without padding, as WebAuthn JSON uses it.
pub(crate) fn b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decodes base64url (padding tolerated), at most `max` bytes.
pub(crate) fn unb64(text: &str, max: usize) -> R<Vec<u8>> {
    if text.len() > max * 4 / 3 + 4 {
        return Err(Refused("value too long"));
    }
    URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|_| Refused("invalid base64url"))
}

/// The bytes a login assertion signs: authenticator data, then the hash of
/// the client data.
pub(crate) fn signed_bytes(auth_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
    let mut m = auth_data.to_vec();
    m.extend_from_slice(&Sha256::digest(client_data_json));
    m
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    /// CBOR encoding for tests: just what authenticators send.
    pub(crate) fn enc(v: &Cbor) -> Vec<u8> {
        fn head(major: u8, n: u64, out: &mut Vec<u8>) {
            let m = major << 5;
            match n {
                0..=23 => out.push(m | n as u8),
                24..=0xff => out.extend([m | 24, n as u8]),
                0x100..=0xffff => {
                    out.push(m | 25);
                    out.extend((n as u16).to_be_bytes());
                }
                _ => {
                    out.push(m | 26);
                    out.extend((n as u32).to_be_bytes());
                }
            }
        }
        let mut out = Vec::new();
        match v {
            Cbor::Int(i) if *i >= 0 => head(0, *i as u64, &mut out),
            Cbor::Int(i) => head(1, (-1 - *i) as u64, &mut out),
            Cbor::Bytes(b) => {
                head(2, b.len() as u64, &mut out);
                out.extend(b);
            }
            Cbor::Text(t) => {
                head(3, t.len() as u64, &mut out);
                out.extend(t.as_bytes());
            }
            Cbor::Array(a) => {
                head(4, a.len() as u64, &mut out);
                for x in a {
                    out.extend(enc(x));
                }
            }
            Cbor::Map(m) => {
                head(5, m.len() as u64, &mut out);
                for (k, x) in m {
                    out.extend(enc(k));
                    out.extend(enc(x));
                }
            }
            Cbor::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
            Cbor::Null => out.push(0xf6),
        }
        out
    }

    /// A software authenticator with a P-256 key.
    pub(crate) struct Authenticator {
        pub key: EcdsaKeyPair,
        pub id: Vec<u8>,
        pub count: u32,
    }

    impl Authenticator {
        pub(crate) fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
            let mut id = vec![0u8; 16];
            getrandom::fill(&mut id).unwrap();
            Self { key, id, count: 0 }
        }

        pub(crate) fn cose(&self) -> Cbor {
            let point = self.key.public_key().as_ref();
            Cbor::Map(vec![
                (Cbor::Int(1), Cbor::Int(2)),
                (Cbor::Int(3), Cbor::Int(-7)),
                (Cbor::Int(-1), Cbor::Int(1)),
                (Cbor::Int(-2), Cbor::Bytes(point[1..33].to_vec())),
                (Cbor::Int(-3), Cbor::Bytes(point[33..65].to_vec())),
            ])
        }

        pub(crate) fn auth_data(&self, rp_id: &str, flags: u8, attested: bool) -> Vec<u8> {
            let mut d = Sha256::digest(rp_id.as_bytes()).to_vec();
            d.push(flags | if attested { FLAG_AT } else { 0 });
            d.extend(self.count.to_be_bytes());
            if attested {
                d.extend([0u8; 16]);
                d.extend((self.id.len() as u16).to_be_bytes());
                d.extend(&self.id);
                d.extend(enc(&self.cose()));
            }
            d
        }

        pub(crate) fn sign(&self, message: &[u8]) -> Vec<u8> {
            self.key
                .sign(&SystemRandom::new(), message)
                .unwrap()
                .as_ref()
                .to_vec()
        }
    }

    pub(crate) fn client(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false
        }))
        .unwrap()
    }

    #[test]
    fn cbor_is_read_strictly() {
        let v = Cbor::Map(vec![
            (
                Cbor::Text("a".into()),
                Cbor::Array(vec![Cbor::Int(-300), Cbor::Bool(true)]),
            ),
            (Cbor::Int(1), Cbor::Bytes(vec![1, 2, 3])),
        ]);
        let bytes = enc(&v);
        assert_eq!(cbor(&bytes).unwrap(), (v, &[][..]));
        for bad in [
            &[0x5f][..],                     // indefinite-length bytes
            &[0x9f, 0xff],                   // indefinite array
            &[0xc0, 0x00],                   // a tag
            &[0xfb, 0, 0, 0, 0, 0, 0, 0, 0], // a float
            &[0x5a, 0xff, 0xff, 0xff, 0xff], // a length beyond the data
            &[0xa2, 0x01, 0x01, 0x01, 0x02], // a duplicate key
            &[0x78, 0x02, 0xff, 0xfe],       // invalid UTF-8
        ] {
            assert!(cbor(bad).is_err(), "{bad:x?}");
        }
        // Deep nesting stops.
        let deep: Vec<u8> = std::iter::repeat_n(0x81, 64).chain([0x00]).collect();
        assert!(cbor(&deep).is_err());
        // A huge declared map is refused before allocating.
        assert!(cbor(&[0xba, 0x7f, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn authenticator_data_is_checked() {
        let a = Authenticator::new();
        let good = a.auth_data("example.com", FLAG_UP | FLAG_UV, true);
        let parsed = auth_data(&good, "example.com", true).unwrap();
        let (id, key) = parsed.credential.unwrap();
        assert_eq!(id, a.id);
        assert!(matches!(key, PublicKey::Es256 { .. }));
        assert_eq!(
            auth_data(&good, "evil.example", true).unwrap_err(),
            Refused("authenticator data for another relying party")
        );
        let no_uv = a.auth_data("example.com", FLAG_UP, false);
        assert_eq!(
            auth_data(&no_uv, "example.com", true).unwrap_err(),
            Refused("user not verified")
        );
        assert!(auth_data(&no_uv, "example.com", false).is_ok());
        let no_up = a.auth_data("example.com", FLAG_UV, false);
        assert!(auth_data(&no_up, "example.com", false).is_err());
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(auth_data(&trailing, "example.com", true).is_err());
        assert!(auth_data(&good[..40], "example.com", true).is_err());
    }

    #[test]
    fn keys_and_signatures() {
        let a = Authenticator::new();
        let key = cose_key(&a.cose()).unwrap();
        assert!(key.verify(b"message", &a.sign(b"message")));
        assert!(!key.verify(b"other", &a.sign(b"message")));
        // Unsupported or inconsistent keys.
        for bad in [
            Cbor::Map(vec![
                (Cbor::Int(1), Cbor::Int(2)),
                (Cbor::Int(3), Cbor::Int(-35)),
            ]),
            Cbor::Map(vec![
                (Cbor::Int(1), Cbor::Int(2)),
                (Cbor::Int(3), Cbor::Int(-7)),
                (Cbor::Int(-1), Cbor::Int(2)),
                (Cbor::Int(-2), Cbor::Bytes(vec![0; 32])),
                (Cbor::Int(-3), Cbor::Bytes(vec![0; 32])),
            ]),
            Cbor::Map(vec![
                (Cbor::Int(1), Cbor::Int(3)),
                (Cbor::Int(3), Cbor::Int(-257)),
                (Cbor::Int(-1), Cbor::Bytes(vec![1; 128])),
                (Cbor::Int(-2), Cbor::Bytes(vec![1, 0, 1])),
            ]),
        ] {
            assert!(cose_key(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn client_data_is_checked() {
        let origins = vec!["https://app.example.com".to_string()];
        let ok = client("webauthn.get", "abc", "https://app.example.com");
        assert_eq!(client_data(&ok, "webauthn.get", &origins).unwrap(), "abc");
        let wrong_kind = client("webauthn.create", "abc", "https://app.example.com");
        assert!(client_data(&wrong_kind, "webauthn.get", &origins).is_err());
        let evil = client("webauthn.get", "abc", "https://evil.example");
        assert!(client_data(&evil, "webauthn.get", &origins).is_err());
        let framed = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get", "challenge": "abc",
            "origin": "https://app.example.com", "crossOrigin": true
        }))
        .unwrap();
        assert!(client_data(&framed, "webauthn.get", &origins).is_err());
    }
}

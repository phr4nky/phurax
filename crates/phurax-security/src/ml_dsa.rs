//! ML-DSA signatures on tokens (RFC 9964, "ML-DSA for JOSE and COSE").
//!
//! `jsonwebtoken` knows neither the algorithms nor the `AKP` key type, so
//! tokens with an `ML-DSA-*` header are read, verified (aws-lc-rs) and have
//! their registered claims checked here. The rules are those of
//! [`jsonwebtoken::Validation`], which the caller fills the same way for
//! every algorithm.

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{ML_DSA_44, ML_DSA_65, ML_DSA_87, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::Validation;
use serde::Deserialize;
use serde_json::Value;

/// An ML-DSA parameter set (FIPS 204), named as in the `alg` member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MlDsa {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsa {
    fn from_name(alg: &str) -> Option<Self> {
        match alg {
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            "ML-DSA-87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// Bytes of a public key and of a signature (RFC 9964, table 1).
    fn sizes(self) -> (usize, usize) {
        match self {
            Self::MlDsa44 => (1312, 2420),
            Self::MlDsa65 => (1952, 3309),
            Self::MlDsa87 => (2592, 4627),
        }
    }
}

/// The header members of a token that matter here.
#[derive(Deserialize)]
pub(crate) struct Header {
    alg: String,
    pub(crate) kid: Option<String>,
    pub(crate) typ: Option<String>,
    crit: Option<Value>,
    b64: Option<Value>,
}

/// The header of a token signed with ML-DSA; `None` for any other token,
/// which `jsonwebtoken` then judges.
pub(crate) fn header(token: &str) -> Option<Result<(MlDsa, Header), String>> {
    let raw = URL_SAFE_NO_PAD.decode(token.split('.').next()?).ok()?;
    let header: Header = serde_json::from_slice(&raw).ok()?;
    let alg = MlDsa::from_name(&header.alg)?;
    // No extension is understood (RFC 7515 §4.1.11), nor an unencoded
    // payload (RFC 7797).
    if header.crit.is_some() || header.b64.is_some() {
        return Some(Err("the token header has critical extensions".into()));
    }
    Some(Ok((alg, header)))
}

/// A public `AKP` key, of a JWKS or a DPoP proof.
#[derive(Clone)]
pub(crate) struct Key {
    pub(crate) kid: Option<String>,
    pub(crate) alg: MlDsa,
    public: Vec<u8>,
}

/// The ML-DSA signing keys in a JWKS document. Unusable ones are skipped,
/// like keys of unknown types (RFC 7517 §5): they verify nothing.
pub(crate) fn keys(jwks: &Value) -> Vec<Key> {
    let all = jwks.get("keys").and_then(Value::as_array);
    all.into_iter()
        .flatten()
        .filter_map(Key::from_jwk)
        .collect()
}

impl Key {
    pub(crate) fn from_jwk(jwk: &Value) -> Option<Self> {
        let text = |k: &str| jwk.get(k).and_then(Value::as_str);
        if text("kty") != Some("AKP") {
            return None;
        }
        // `alg` is required for AKP keys and fixes the parameter set.
        let alg = MlDsa::from_name(text("alg")?)?;
        let kid = text("kid").map(String::from);
        if jwk.get("use").is_some_and(|u| u != "sig") {
            return None;
        }
        if jwk.get("key_ops").is_some_and(|ops| {
            !ops.as_array()
                .is_some_and(|ops| ops.iter().any(|o| o == "verify"))
        }) {
            return None;
        }
        if jwk.get("priv").is_some() {
            tracing::warn!(
                kid = %phurax_core::log::text(&kid.as_deref().unwrap_or_default()),
                "the JWKS publishes the private part of an ML-DSA key: the key is ignored"
            );
            return None;
        }
        let public = URL_SAFE_NO_PAD.decode(text("pub")?).ok()?;
        (public.len() == alg.sizes().0).then_some(Self { kid, alg, public })
    }

    /// Verifies the token's signature over its header and payload and
    /// returns the claims, checked as `rules` says.
    pub(crate) fn decode(&self, token: &str, rules: &Validation) -> Result<Value, String> {
        let (message, signature) = token.rsplit_once('.').ok_or("malformed token")?;
        let (_, payload) = message.split_once('.').ok_or("malformed token")?;
        self.verify(message.as_bytes(), signature)?;
        let payload = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| "malformed payload")?;
        let claims: Value = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        check_claims(&claims, rules, now)?;
        Ok(claims)
    }

    fn verify(&self, message: &[u8], signature: &str) -> Result<(), String> {
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| "malformed signature")?;
        if signature.len() != self.alg.sizes().1 {
            return Err("the signature has the wrong length".into());
        }
        let algorithm = match self.alg {
            MlDsa::MlDsa44 => &ML_DSA_44,
            MlDsa::MlDsa65 => &ML_DSA_65,
            MlDsa::MlDsa87 => &ML_DSA_87,
        };
        UnparsedPublicKey::new(algorithm, &self.public)
            .verify(message, &signature)
            .map_err(|_| "InvalidSignature".into())
    }
}

/// Seconds since the epoch in a numeric claim: `None` if absent, an error
/// if it is no such number.
fn seconds(claims: &Value, name: &str) -> Result<Option<u64>, String> {
    let Some(value) = claims.get(name) else {
        return Ok(None);
    };
    value
        .as_u64()
        .or_else(|| {
            value
                .as_f64()
                .filter(|s| (0.0..u64::MAX as f64).contains(s))
                .map(|s| s.round() as u64)
        })
        .map(Some)
        .ok_or_else(|| format!("the {name} claim is not a time"))
}

/// The registered claims `exp`, `nbf`, `iss` and `aud`, as `rules` says.
fn check_claims(claims: &Value, rules: &Validation, now: u64) -> Result<(), String> {
    for name in &rules.required_spec_claims {
        if claims.get(name).is_none_or(Value::is_null) {
            return Err(format!("the {name} claim is missing"));
        }
    }
    if rules.validate_exp
        && seconds(claims, "exp")?.is_some_and(|exp| exp < now.saturating_sub(rules.leeway))
    {
        return Err("ExpiredSignature".into());
    }
    if rules.validate_nbf
        && seconds(claims, "nbf")?.is_some_and(|nbf| nbf > now.saturating_add(rules.leeway))
    {
        return Err("ImmatureSignature".into());
    }
    if let (Some(accepted), Some(iss)) = (&rules.iss, claims.get("iss"))
        && !iss.as_str().is_some_and(|iss| accepted.contains(iss))
    {
        return Err("InvalidIssuer".into());
    }
    if rules.validate_aud
        && let Some(aud) = claims.get("aud")
    {
        let accepted =
            |aud: &str| -> bool { rules.aud.as_ref().is_some_and(|all| all.contains(aud)) };
        let named = match aud {
            Value::String(aud) => accepted(aud),
            // Every entry has to be a string, one of them this API.
            Value::Array(all) => {
                all.iter().all(Value::is_string)
                    && all.iter().filter_map(Value::as_str).any(accepted)
            }
            _ => false,
        };
        if !named {
            return Err("InvalidAudience".into());
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aws_lc_rs::signature::{
        KeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
    };
    use serde_json::json;

    /// An identity provider's key pair, from a fixed test seed.
    pub(crate) struct Signer {
        alg: &'static str,
        pair: PqdsaKeyPair,
    }

    impl Signer {
        pub(crate) fn new(alg: &'static str, seed: u8) -> Self {
            let signing = match alg {
                "ML-DSA-44" => &ML_DSA_44_SIGNING,
                "ML-DSA-65" => &ML_DSA_65_SIGNING,
                _ => &ML_DSA_87_SIGNING,
            };
            let pair = PqdsaKeyPair::from_seed(signing, &[seed; 32]).unwrap();
            Self { alg, pair }
        }

        pub(crate) fn jwk(&self, kid: &str) -> Value {
            let public = URL_SAFE_NO_PAD.encode(self.pair.public_key().as_ref());
            json!({ "kty": "AKP", "alg": self.alg, "kid": kid, "use": "sig", "pub": public })
        }

        pub(crate) fn token(&self, header: Value, claims: &Value) -> String {
            let mut full = json!({ "alg": self.alg });
            for (k, v) in header.as_object().unwrap() {
                full[k] = v.clone();
            }
            let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
            let message = format!("{}.{}", part(&full), part(claims));
            let mut signature = vec![0; self.pair.algorithm().signature_len()];
            self.pair.sign(message.as_bytes(), &mut signature).unwrap();
            format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature))
        }
    }

    /// RFC 9964, appendix A.1: the published keys verify the published JWS.
    #[test]
    fn the_examples_of_rfc_9964_verify() {
        let examples: Vec<Value> =
            serde_json::from_str(include_str!("../tests/fixtures/rfc9964-jose.json")).unwrap();
        assert_eq!(examples.len(), 3);
        for example in &examples {
            let jws = example["jws"].as_str().unwrap();
            let (alg, head) = header(jws).unwrap().unwrap();
            let [key] = keys(&json!({ "keys": [example["jwk"]] }))
                .try_into()
                .ok()
                .unwrap();
            assert_eq!((key.alg, &key.kid), (alg, &head.kid));
            let (message, signature) = jws.rsplit_once('.').unwrap();
            key.verify(message.as_bytes(), signature).unwrap();
            let altered = message.replacen('.', ".A", 1);
            assert!(key.verify(altered.as_bytes(), signature).is_err());
        }
    }

    #[test]
    fn only_well_formed_public_signing_keys_are_taken() {
        let good = Signer::new("ML-DSA-65", 1).jwk("a");
        let count = |jwk: Value| keys(&json!({ "keys": [jwk] })).len();
        let with = |name: &str, value: Value| {
            let mut jwk = good.clone();
            jwk[name] = value;
            jwk
        };
        assert_eq!(count(good.clone()), 1);
        assert_eq!(count(with("key_ops", json!(["verify"]))), 1);
        for (name, value) in [
            ("alg", json!("ML-DSA-44")), // the key of another parameter set
            ("alg", json!("ES256")),
            ("alg", Value::Null),
            ("kty", json!("OKP")),
            ("use", json!("enc")),
            ("key_ops", json!(["sign"])),
            ("pub", json!("AAAA")),
            ("priv", json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")),
        ] {
            assert_eq!(count(with(name, value.clone())), 0, "{name}: {value}");
        }
    }

    /// The claim rules agree with `jsonwebtoken`'s, which judge every other
    /// token: the same claims are accepted and refused by both.
    #[test]
    fn claims_are_judged_as_for_other_algorithms() {
        let pem = include_bytes!("../tests/fixtures/test-only-private.pem");
        let rsa = jsonwebtoken::EncodingKey::from_rsa_pem(pem).unwrap();
        let jwks: jsonwebtoken::jwk::JwkSet =
            serde_json::from_str(include_str!("../tests/fixtures/test-only-jwks.json")).unwrap();
        let rsa_public = jsonwebtoken::DecodingKey::from_jwk(&jwks.keys[0]).unwrap();
        let signer = Signer::new("ML-DSA-44", 1);
        let [key] = keys(&json!({ "keys": [signer.jwk("a")] }))
            .try_into()
            .ok()
            .unwrap();

        let mut rules = Validation::new(jsonwebtoken::Algorithm::RS256);
        rules.leeway = 30;
        rules.validate_nbf = true;
        rules.set_issuer(&["https://idp"]);
        rules.set_audience(&["api"]);
        rules.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
        let now = jsonwebtoken::get_current_timestamp();
        let good = json!({ "iss": "https://idp", "sub": "alice", "aud": "api", "exp": now + 300 });
        let cases = [
            (true, "sub", json!("bob")),
            (true, "aud", json!(["other", "api"])),
            (true, "exp", json!(now - 10)),
            (true, "exp", json!(now as f64 + 0.5)),
            (true, "nbf", json!(now + 10)),
            (false, "exp", json!(now - 60)),
            (false, "exp", json!((now + 300).to_string())),
            (false, "exp", json!(-1)),
            (false, "exp", Value::Null),
            (false, "nbf", json!(now + 60)),
            (false, "nbf", json!("soon")),
            (false, "iss", json!("https://evil")),
            (false, "iss", Value::Null),
            (false, "aud", json!("other")),
            (false, "aud", json!([])),
            (false, "aud", json!(["api", 1])),
            (false, "aud", Value::Null),
            (false, "sub", Value::Null),
        ];
        for (accepted, name, value) in cases {
            let mut claims = good.clone();
            claims[name] = value.clone();
            let ours = key.decode(&signer.token(json!({}), &claims), &rules);
            let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
            let token = jsonwebtoken::encode(&header, &claims, &rsa).unwrap();
            let theirs = jsonwebtoken::decode::<Value>(&token, &rsa_public, &rules);
            assert_eq!(ours.is_ok(), accepted, "{name} = {value}: {ours:?}");
            assert_eq!(theirs.is_ok(), accepted, "{name} = {value}: {theirs:?}");
        }
    }
}

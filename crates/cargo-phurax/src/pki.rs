//! `cargo phurax pki`: an internal certificate authority for service-to-
//! service TLS and mTLS, with ML-DSA-65 (FIPS 204) signatures by default.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};

/// What a certificate is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Usage {
    /// TLS servers.
    Server,
    /// mTLS clients.
    Client,
    /// Both: a service that serves and calls others.
    Both,
}

/// An ML-DSA-65 key from aws-lc-rs, for rcgen (which cannot read one back
/// from PKCS#8).
struct MlDsa {
    pair: PqdsaKeyPair,
    public: Vec<u8>,
}

impl MlDsa {
    fn from_pkcs8(der: &[u8]) -> Option<Self> {
        let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, der).ok()?;
        let public = pair.public_key().as_ref().to_vec();
        Some(Self { pair, public })
    }
}

impl rcgen::PublicKeyData for MlDsa {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_65
    }
}

impl rcgen::SigningKey for MlDsa {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        let mut sig = vec![0; self.pair.algorithm().signature_len()];
        let len = self
            .pair
            .sign(msg, &mut sig)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        sig.truncate(len);
        Ok(sig)
    }
}

/// The CA key: ML-DSA-65, or ECDSA P-256 for a `--classic` CA.
enum CaKey {
    MlDsa(MlDsa),
    Classic(rcgen::KeyPair),
}

impl CaKey {
    fn read(pem: &str) -> Result<Self> {
        let der = pem_der(pem).context("ca.key is not a PEM private key")?;
        if let Some(k) = MlDsa::from_pkcs8(&der) {
            return Ok(Self::MlDsa(k));
        }
        rcgen::KeyPair::from_pem(pem)
            .map(Self::Classic)
            .context("ca.key is neither an ML-DSA-65 nor an ECDSA key")
    }

    fn leaf_algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            Self::MlDsa(_) => &rcgen::PKCS_ML_DSA_65,
            Self::Classic(_) => &rcgen::PKCS_ECDSA_P256_SHA256,
        }
    }
}

fn pem_der(pem: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let body: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

/// Writes a file that must not exist yet; keys only for the owner.
fn create(path: &Path, contents: &str, secret: bool) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow::anyhow!("{} exists; remove it first to replace it", path.display())
        } else {
            anyhow::anyhow!("cannot write {}: {e}", path.display())
        }
    })?;
    std::io::Write::write_all(&mut file, contents.as_bytes())
        .with_context(|| format!("cannot write {}", path.display()))
}

/// Refuses to write a private key into a git work tree where git does not
/// ignore it: `git add -A` would commit it, and every reader of the
/// repository could sign certificates. Without git, or outside a work tree,
/// there is nothing to check. With `allow`, a warning instead.
fn not_committable(dir: &Path, key: &Path, allow: bool) -> Result<Option<String>> {
    let Some(file) = key.file_name() else {
        return Ok(None);
    };
    // 0: ignored, 1: not ignored, 128: not a git work tree (or no git).
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["check-ignore", "-q", "--"])
        .arg(file)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if !matches!(status, Ok(s) if s.code() == Some(1)) {
        return Ok(None);
    }
    let problem = format!(
        "{} would be written into a git work tree and is not ignored: `git add -A` would commit \
         the private key. Add `/{}/` (or `*.key`) to .gitignore and .dockerignore, or pass --dir \
         with a directory outside the repository",
        key.display(),
        dir.file_name().map_or_else(
            || dir.display().to_string(),
            |d| d.to_string_lossy().into_owned()
        )
    );
    if allow {
        Ok(Some(format!("warning: {problem}.\n\n")))
    } else {
        bail!("{problem} (--allow-unignored writes it anyway)")
    }
}

fn validity(params: &mut rcgen::CertificateParams, days: u32) -> Result<()> {
    if !(1..=36_500).contains(&days) {
        bail!("--days: use 1 to 36500");
    }
    let now = std::time::SystemTime::now();
    // A little slack for clocks that run behind.
    params.not_before = (now - std::time::Duration::from_secs(300)).into();
    params.not_after = (now + std::time::Duration::from_secs(u64::from(days) * 86_400)).into();
    Ok(())
}

fn serial(params: &mut rcgen::CertificateParams) -> Result<()> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| anyhow::anyhow!("no randomness"))?;
    bytes[0] &= 0x7f;
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&bytes));
    Ok(())
}

/// `cargo phurax pki ca`: a new root in `dir` (ca.crt, ca.key).
pub fn ca(
    dir: &Path,
    name: &str,
    days: u32,
    classic: bool,
    allow_unignored: bool,
) -> Result<String> {
    if name.trim().is_empty() {
        bail!("--name: the CA needs a name");
    }
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let warning = not_committable(dir, &dir.join("ca.key"), allow_unignored)?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name.trim());
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    validity(&mut params, days)?;
    serial(&mut params)?;
    let alg = if classic {
        &rcgen::PKCS_ECDSA_P256_SHA256
    } else {
        &rcgen::PKCS_ML_DSA_65
    };
    let key = rcgen::KeyPair::generate_for(alg)?;
    let cert = params.self_signed(&key)?;
    let (crt, key_path) = (dir.join("ca.crt"), dir.join("ca.key"));
    // The key first: a CA certificate without its key is useless.
    create(&key_path, &key.serialize_pem(), true)?;
    create(&crt, &cert.pem(), false)?;
    let algorithm = if classic { "ECDSA P-256" } else { "ML-DSA-65" };
    Ok(format!(
        "{}Internal CA `{name}` ({algorithm}, {days} days):\n\n  {}  trust it: [server.tls] \
         client_ca_file, [rest_clients.<name>.tls] ca_cert\n  {}  keep it offline or in your \
         secret store; it signs every certificate\n\nIssue certificates with `cargo phurax pki \
         issue <dns-name>`.\n",
        warning.unwrap_or_default(),
        crt.display(),
        key_path.display()
    ))
}

/// `cargo phurax pki issue`: a certificate for `name`, signed by the CA in
/// `dir`.
pub fn issue(
    dir: &Path,
    name: &str,
    extra: &[String],
    usage: Usage,
    days: u32,
    allow_unignored: bool,
) -> Result<String> {
    let names: Vec<String> = std::iter::once(name.to_string())
        .chain(extra.iter().cloned())
        .collect();
    for n in &names {
        let ok = !n.is_empty()
            && n.len() <= 253
            && (n.parse::<std::net::IpAddr>().is_ok()
                || n.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                }));
        if !ok {
            bail!(
                "`{n}` is not a DNS name (lowercase, no wildcard) or IP address, e.g. \
                 billing.shop.internal"
            );
        }
    }
    let read = |f: &str| {
        let path = dir.join(f);
        fs::read_to_string(&path).with_context(|| {
            format!(
                "cannot read {}: create the CA first with `cargo phurax pki ca`",
                path.display()
            )
        })
    };
    let ca_cert = read("ca.crt")?;
    let ca_key = CaKey::read(&read("ca.key")?)?;
    let mut params = rcgen::CertificateParams::new(names.clone())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = match usage {
        Usage::Server => vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth],
        Usage::Client => vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth],
        Usage::Both => vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ],
    };
    params.use_authority_key_identifier_extension = true;
    validity(&mut params, days)?;
    serial(&mut params)?;
    let key = rcgen::KeyPair::generate_for(ca_key.leaf_algorithm())?;
    let cert = match ca_key {
        CaKey::MlDsa(k) => {
            params.signed_by(&key, &rcgen::Issuer::from_ca_cert_pem(&ca_cert, k)?)?
        }
        CaKey::Classic(k) => {
            params.signed_by(&key, &rcgen::Issuer::from_ca_cert_pem(&ca_cert, k)?)?
        }
    };
    let file = name.replace(':', "_");
    let (crt, key_path) = (
        dir.join(format!("{file}.crt")),
        dir.join(format!("{file}.key")),
    );
    let warning = not_committable(dir, &key_path, allow_unignored)?;
    create(&key_path, &key.serialize_pem(), true)?;
    create(&crt, &cert.pem(), false)?;
    Ok(format!(
        "{}Certificate for {} ({days} days, {}):\n\n  {}\n  {}\n\nAs a server:\n\n[server.tls]\n\
         cert_file = \"{}\"\nkey_file = \"{}\"\n\nAs a client of another Phurax service:\n\n\
         [rest_clients.<name>.tls]\nclient_cert = \"{}\"\nclient_key = \"{}\"\nca_cert = \"{}\"\n\n\
         The service it calls maps it to a principal:\n\n[auth.mtls.clients.<name>]\nname = \
         \"{name}\"\nroles = [\"service\"]\n\nIn Kubernetes, mount both files from a secret; the \
         server reloads them when they change.\n",
        warning.unwrap_or_default(),
        names.join(", "),
        match usage {
            Usage::Server => "server",
            Usage::Client => "client",
            Usage::Both => "server and client",
        },
        crt.display(),
        key_path.display(),
        crt.display(),
        key_path.display(),
        crt.display(),
        key_path.display(),
        dir.join("ca.crt").display(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp() -> PathBuf {
        let mut b = [0u8; 8];
        aws_lc_rs::rand::fill(&mut b).unwrap();
        let d = std::env::temp_dir().join(format!(
            "phurax-pki-{}",
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn issues_ml_dsa_certificates_that_chain_to_the_ca() {
        let dir = tmp();
        ca(&dir, "test CA", 30, false, false).unwrap();
        assert!(
            ca(&dir, "test CA", 30, false, false).is_err(),
            "never overwrites"
        );
        issue(&dir, "billing.shop.internal", &[], Usage::Both, 30, false).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("ca.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
        let der = |f: &str| pem_der(&fs::read_to_string(dir.join(f)).unwrap()).unwrap();
        let root = der("ca.crt");
        let leaf = der("billing.shop.internal.crt");
        let root = rustls_pki_types::CertificateDer::from(root.as_slice());
        let anchor = webpki::anchor_from_trusted_cert(&root).unwrap();
        let leaf_der = rustls_pki_types::CertificateDer::from(leaf.as_slice());
        let cert = webpki::EndEntityCert::try_from(&leaf_der).unwrap();
        cert.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &[anchor],
            &[],
            rustls_pki_types::UnixTime::now(),
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .unwrap();
        let name = rustls_pki_types::ServerName::try_from("billing.shop.internal").unwrap();
        cert.verify_is_valid_for_subject_name(&name).unwrap();
        assert!(issue(&dir, "*.shop.internal", &[], Usage::Both, 30, false).is_err());
        assert!(issue(&dir, "x", &[], Usage::Both, 0, false).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_keys_a_git_repository_would_commit() {
        let repo = tmp();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        // No git on this machine: nothing the check could do.
        if !git(&["init", "-q"]) {
            return;
        }
        // Only this repository's rules, not the developer's global excludes.
        let empty = repo.join(".git/no-excludes");
        fs::write(&empty, "").unwrap();
        assert!(git(&[
            "config",
            "core.excludesFile",
            empty.to_str().unwrap()
        ]));
        let dir = repo.join("pki");

        let err = ca(&dir, "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not ignored") && err.contains(".gitignore"),
            "{err}"
        );
        assert!(!dir.join("ca.key").exists(), "no key written");

        // The scaffolded .gitignore covers it.
        fs::write(
            repo.join(".gitignore"),
            include_str!("../templates/gitignore"),
        )
        .unwrap();
        let out = ca(&dir, "test CA", 30, false, false).unwrap();
        assert!(!out.contains("warning"), "{out}");
        issue(&dir, "billing.shop.internal", &[], Usage::Both, 30, false).unwrap();

        // Explicitly allowed: written, with a warning.
        let other = repo.join("certs");
        fs::write(repo.join(".gitignore"), "/target\n").unwrap();
        let out = ca(&other, "test CA", 30, false, true).unwrap();
        assert!(out.starts_with("warning:"), "{out}");
        assert!(issue(&other, "api.internal", &[], Usage::Both, 30, false).is_err());
        fs::remove_dir_all(repo).unwrap();
    }

    #[test]
    fn classic_ca_for_clients_without_ml_dsa() {
        let dir = tmp();
        ca(&dir, "classic", 30, true, false).unwrap();
        let out = issue(
            &dir,
            "10.0.0.7",
            &["api.internal".into()],
            Usage::Server,
            30,
            false,
        )
        .unwrap();
        assert!(out.contains("10.0.0.7, api.internal"), "{out}");
        fs::remove_dir_all(dir).unwrap();
    }
}

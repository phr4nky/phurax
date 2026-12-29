//! `cargo-phurax pki`: an internal certificate authority for service-to-
//! service TLS and mTLS, with ML-DSA-65 (FIPS 204) signatures by default.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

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

/// Writes a file that must not exist yet (never through a symbolic link);
/// keys only for the owner.
fn create(path: &Path, contents: &str, secret: bool) -> Result<()> {
    crate::fsx::create_new(path, contents.as_bytes(), secret)
}

/// The git work tree that holds `dir` (canonical), found by looking for a
/// `.git` entry, never by asking git: git's own discovery would also accept
/// `dir` itself as a bare repository, and a checkout can commit a directory
/// laid out as one (with `core.fsmonitor` or hooks that git then runs).
/// A `.git` entry cannot come from a clone: git refuses to check one out.
fn work_tree(dir: &Path) -> Option<(PathBuf, PathBuf)> {
    dir.ancestors().find_map(|d| {
        let git = d.join(".git");
        fs::symlink_metadata(&git)
            .is_ok_and(|m| m.is_dir() || m.is_file())
            .then(|| (d.to_path_buf(), git))
    })
}

/// The exit code of `git <args> -- <path>` in the work tree `root`, with
/// the git directory given explicitly (no discovery), no fsmonitor and no
/// hooks; `None` if git could not be started. git comes from PATH's
/// absolute directories only, and runs with only those in PATH: a relative
/// entry (`.`, an empty one) would start the work tree's own `git` (F-001).
fn git_status(root: &Path, git_dir: &Path, args: &[&str], path: &OsStr) -> Option<i32> {
    let git = crate::program_on_path("git")?;
    let path_env = std::env::join_paths(crate::absolute_path_dirs()).ok()?;
    let status = std::process::Command::new(git)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "safe.bareRepository=explicit",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .arg("--git-dir")
        .arg(git_dir)
        .arg("--work-tree")
        .arg(root)
        .args(args)
        .arg("--")
        .arg(path)
        .current_dir(root)
        .env("PATH", path_env)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        // Pathspec magic as written below, not switched off or globbed.
        .env_remove("GIT_LITERAL_PATHSPECS")
        .env_remove("GIT_GLOB_PATHSPECS")
        .env_remove("GIT_NOGLOB_PATHSPECS")
        .env_remove("GIT_ICASE_PATHSPECS")
        .env("GIT_CEILING_DIRECTORIES", root)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    status.code()
}

/// `git check-ignore` for `rel` in the work tree `root`.
/// `Some(true)`: ignored, `Some(false)`: not ignored, `None`: git could not
/// tell (no git installed, not a repository, a repository git refuses).
fn git_ignores(root: &Path, git_dir: &Path, rel: &Path) -> Option<bool> {
    match git_status(root, git_dir, &["check-ignore", "-q"], rel.as_os_str()) {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

/// Whether git tracks `rel`, in any case variant of its name, in the work
/// tree `root` (`None`: git could not tell). On a case-insensitive file
/// system a committed `pki/CA.KEY` is the file `pki/ca.key`, which git
/// asked for that exact name neither tracks nor (with `/pki/` in
/// .gitignore) fails to ignore (F-015); a case variant is refused on any
/// file system.
fn git_tracks(root: &Path, git_dir: &Path, rel: &Path) -> Option<bool> {
    let mut spec = std::ffi::OsString::from(":(icase,literal)");
    spec.push(rel.as_os_str());
    match git_status(root, git_dir, &["ls-files", "--error-unmatch"], &spec) {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

/// One segment of a `.dockerignore` pattern.
enum Segment {
    /// `**`: any number of directories.
    Deep,
    /// A glob of one path segment.
    Glob(Vec<crate::glob::Item>),
}

/// A `.dockerignore` pattern (without `!`) as segments, read as Docker's
/// moby/patternmatcher reads it: `filepath.Clean`ed (`.` and empty
/// segments dropped, `..` goes up), `\` escapes, `[…]` classes as in Go's
/// regexp. `None` for syntax the CLI does not follow Docker in (an unclosed
/// or POSIX class, `**` inside a segment, and whatever Go's regexp reads
/// otherwise than a glob: a class that can match `/`, `\` before a letter
/// or digit, see [`crate::glob::compile`]): the caller takes the safe
/// reading.
fn docker_pattern(pattern: &str) -> Option<Vec<Segment>> {
    let mut out = Vec::new();
    for seg in pattern.split('/') {
        match seg {
            "" | "." => {}
            // Above the context: matches nothing in it.
            ".." => {
                out.pop()?;
            }
            "**" => out.push(Segment::Deep),
            _ if seg.contains("**") => return None,
            _ => out.push(Segment::Glob(crate::glob::compile(
                seg,
                crate::glob::Dialect::Docker,
            )?)),
        }
    }
    Some(out)
}

/// A path (segments) against a pattern (segments, `**` for any number of
/// directories).
fn glob_path(pattern: &[Segment], path: &[&str]) -> bool {
    crate::glob::wildcard(
        pattern,
        path,
        |p| matches!(p, Segment::Deep),
        |p, seg| match p {
            Segment::Deep => false,
            Segment::Glob(items) => crate::glob::matches(items, seg),
        },
    )
}

/// Whether Docker leaves `rel` (relative to the build context, `/`
/// separated) out of the context, by the rules of `.dockerignore`: a
/// pattern excludes the paths it matches and everything below them, the
/// last matching line wins, `!` includes again. A line starting with `#`
/// is a comment (before trimming, as in Docker). A pattern the CLI cannot
/// read the way Docker does counts as matching when it would include the
/// key again, and as not matching when it would exclude it.
fn docker_ignores(rules: &str, rel: &str) -> bool {
    let path: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let mut ignored = false;
    for (i, line) in rules.lines().enumerate() {
        let line = if i == 0 {
            line.trim_start_matches('\u{feff}')
        } else {
            line
        };
        if line.starts_with('#') {
            continue;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (negate, pattern) = match line.strip_prefix('!') {
            Some(p) => (true, p.trim()),
            None => (false, line),
        };
        let matched = match docker_pattern(pattern) {
            Some(p) if p.is_empty() => continue,
            Some(p) => (1..=path.len()).any(|n| glob_path(&p, &path[..n])),
            None => negate,
        };
        if matched {
            ignored = !negate;
        }
    }
    ignored
}

/// Whether a file name is a Dockerfile: `Dockerfile`, `Containerfile`,
/// `Dockerfile.prod`, `prod.Dockerfile`, `app.dockerfile`, … (any case).
fn is_dockerfile(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".dockerignore") {
        return false;
    }
    ["dockerfile", "containerfile"].iter().any(|f| {
        lower == *f || lower.starts_with(&format!("{f}.")) || lower.ends_with(&format!(".{f}"))
    })
}

/// `key` relative to the build context `ctx`, `/` separated.
fn context_relative(key: &Path, ctx: &Path) -> Option<String> {
    Some(
        key.strip_prefix(ctx)
            .ok()?
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

/// Whether the ignore file at `path` leaves `rel` out. An unreadable ignore
/// file protects nothing.
fn ignore_file_excludes(path: &Path, rel: &str) -> bool {
    crate::fsx::read_checkout(path).is_ok_and(|rules| docker_ignores(&rules, rel))
}

/// The problem with `d` as the build context of `key`, if `d` holds a
/// Dockerfile or an ignore file. BuildKit reads `<Dockerfile>.dockerignore`
/// next to the Dockerfile in place of `.dockerignore`, so every ignore file
/// there (`.dockerignore`, `Dockerfile.dockerignore`,
/// `prod.Dockerfile.dockerignore` …) must leave the key out, and a
/// Dockerfile without its own ignore file needs a `.dockerignore`.
fn context_problem(d: &Path, key: &Path) -> Option<String> {
    let rel = context_relative(key, d)?;
    let mut ignores = Vec::new();
    let mut dockerfiles = Vec::new();
    for entry in fs::read_dir(d).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !entry.path().is_file() {
            continue;
        }
        if name.ends_with(".dockerignore") {
            ignores.push(name);
        } else if is_dockerfile(&name) {
            dockerfiles.push(name);
        }
    }
    if ignores.is_empty() && dockerfiles.is_empty() {
        return None;
    }
    ignores.sort();
    dockerfiles.sort();
    let mut problems = Vec::new();
    let leaking: Vec<String> = ignores
        .iter()
        .filter(|name| !ignore_file_excludes(&d.join(name), &rel))
        .map(|name| d.join(name).display().to_string())
        .collect();
    if !leaking.is_empty() {
        problems.push(format!(
            "{} does not exclude it, so `COPY . .` in a Docker build copies the private key \
             into the image",
            leaking.join(", ")
        ));
    }
    if !ignores.iter().any(|n| n == ".dockerignore") {
        let bare: Vec<&str> = dockerfiles
            .iter()
            .filter(|f| !ignores.contains(&format!("{f}.dockerignore")))
            .map(String::as_str)
            .collect();
        if !bare.is_empty() {
            problems.push(format!(
                "{} has a Dockerfile ({}) but no .dockerignore, so `COPY . .` copies the \
                 private key into the image",
                d.display(),
                bare.join(", ")
            ));
        }
    }
    (!problems.is_empty()).then(|| problems.join("; "))
}

/// At most this many directories are searched for Dockerfiles.
const MAX_DIRS: usize = 10_000;
/// And at most this deep below the top.
const MAX_DEPTH: usize = 8;

/// The Dockerfiles below `top` (not following links; skipping `.git`,
/// `target` and `node_modules`), sorted.
fn dockerfiles_under(top: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![(top.to_path_buf(), 0usize)];
    let mut visited = 0;
    while let Some((dir, depth)) = stack.pop() {
        visited += 1;
        if visited > MAX_DIRS {
            break;
        }
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if kind.is_dir() {
                if depth < MAX_DEPTH && !matches!(name.as_str(), ".git" | "target" | "node_modules")
                {
                    stack.push((entry.path(), depth + 1));
                }
            } else if kind.is_file() && is_dockerfile(&name) {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

/// Where a Docker build would put `key` into its context.
///
/// Every directory from the key's up to `top` that holds a Dockerfile or an
/// ignore file is taken as a context (see [`context_problem`]).
///
/// With `search` (`top` is the project: a git work tree or a Cargo
/// project), a Dockerfile elsewhere below it (e.g. `docker/Dockerfile`)
/// reaches the
/// key only when it is built with a directory above the key as context
/// (`docker build -f docker/Dockerfile .`); the nearest such directory is
/// taken. BuildKit then reads `docker/Dockerfile.dockerignore` (next to the
/// Dockerfile) in place of the context's `.dockerignore`: that file must
/// exclude the key (relative to the context); without it, the context needs
/// a `.dockerignore`, which the first rule checks.
///
/// `None` when every ignore file a build would use leaves the key out.
fn docker_exposure(key: &Path, top: &Path, search: bool) -> Option<String> {
    let key_dir = key.parent()?;
    let mut problems = Vec::new();
    for d in key_dir.ancestors() {
        problems.extend(context_problem(d, key));
        if d == top {
            break;
        }
    }
    if search && key_dir.starts_with(top) {
        for dockerfile in dockerfiles_under(top) {
            let Some(dir) = dockerfile.parent() else {
                continue;
            };
            if key_dir.starts_with(dir) {
                // In a directory on the key's path: checked above.
                continue;
            }
            let Some(ctx) = dir.ancestors().find(|a| key_dir.starts_with(a)) else {
                continue;
            };
            let Some(rel) = context_relative(key, ctx) else {
                continue;
            };
            let build = format!(
                "`docker build -f {} {}`",
                dockerfile
                    .strip_prefix(ctx)
                    .unwrap_or(&dockerfile)
                    .display(),
                ctx.display()
            );
            let mut own = dockerfile.clone().into_os_string();
            own.push(".dockerignore");
            let own = PathBuf::from(own);
            if own.is_file() {
                if !ignore_file_excludes(&own, &rel) {
                    problems.push(format!(
                        "{} does not exclude it (as {rel}), and BuildKit uses it in place of \
                         .dockerignore for {build}, so `COPY . .` copies the private key into \
                         the image",
                        own.display()
                    ));
                }
            } else if !ctx.join(".dockerignore").is_file() {
                problems.push(format!(
                    "{build} would use {} as build context, which has no .dockerignore (nor \
                     {}), so `COPY . .` copies the private key into the image",
                    ctx.display(),
                    own.display()
                ));
            }
        }
    }
    problems.dedup();
    (!problems.is_empty()).then(|| problems.join("; "))
}

/// Refuses to write a private key where it would leak: into a git work tree
/// that does not ignore it (`git add -A` would commit it, and every reader
/// of the repository could sign certificates), or into a Docker build
/// context whose `.dockerignore` does not exclude it. With `allow`, a
/// warning instead.
fn not_committable(dir: &Path, key: &Path, allow: bool) -> Result<Option<String>> {
    let Some(file) = key.file_name() else {
        return Ok(None);
    };
    let dir = dir
        .canonicalize()
        .with_context(|| format!("cannot read {}", dir.display()))?;
    let key_abs = dir.join(file);
    let tree = work_tree(&dir);
    let mut problems = Vec::new();
    if let Some((root, git_dir)) = &tree
        && let Ok(rel) = key_abs.strip_prefix(root)
    {
        // git ignores no tracked file; a tracked case variant of the name
        // is the same file on a case-insensitive file system (F-015).
        let tracked = git_tracks(root, git_dir, rel) == Some(true);
        match git_ignores(root, git_dir, rel) {
            Some(true) if tracked => problems.push(
                "git tracks a file of this name (in some letter case) in the git work tree: \
                 `git add -A` would commit the private key"
                    .to_string(),
            ),
            Some(true) => {}
            Some(false) => problems.push(
                "it would be written into a git work tree and is not ignored: `git add -A` \
                 would commit the private key"
                    .to_string(),
            ),
            // Not knowing is no reason to write it: fail closed.
            None => problems.push(format!(
                "it would be written into the git work tree {} and git could not tell whether \
                 it ignores it (git missing, or a repository git refuses), so `git add -A` may \
                 commit the private key",
                root.display()
            )),
        }
    }
    // Docker: up to the work tree, else up to the Cargo project, else the
    // directory above the key's. Only a project (work tree or Cargo project)
    // is searched for Dockerfiles in other directories.
    let project = tree.map(|(root, _)| root).or_else(|| {
        dir.ancestors()
            .find(|d| d.join("Cargo.toml").is_file())
            .map(Path::to_path_buf)
    });
    let top = project
        .clone()
        .unwrap_or_else(|| dir.parent().unwrap_or(&dir).to_path_buf());
    problems.extend(docker_exposure(&key_abs, &top, project.is_some()));
    if problems.is_empty() {
        return Ok(None);
    }
    // File and directory names come from the checkout.
    let problem = crate::term::safe(&format!(
        "{}: {}. Add `/{}/` (or `*.key`) to .gitignore and `/{}/` (or `**/*.key`) to \
         .dockerignore, or pass --dir with a directory outside the repository",
        key.display(),
        problems.join("; "),
        dir.file_name().map_or_else(
            || dir.display().to_string(),
            |d| d.to_string_lossy().into_owned()
        ),
        dir.file_name().map_or_else(
            || dir.display().to_string(),
            |d| d.to_string_lossy().into_owned()
        ),
    ));
    if allow {
        Ok(Some(format!("warning: {problem}.\n\n")))
    } else {
        bail!("{problem} (--allow-unignored writes it anyway)")
    }
}

/// The directory where `pki ca` records the CA keys it created, outside
/// every project: `$XDG_DATA_HOME/cargo-phurax/pki-ca`, else
/// `~/.local/share/cargo-phurax/pki-ca` (`%LOCALAPPDATA%` on Windows).
/// `None` without such a directory.
#[cfg(not(test))]
fn ca_records() -> Option<PathBuf> {
    let absolute = |v: &str| {
        std::env::var_os(v)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let base = absolute("XDG_DATA_HOME")
        .or_else(|| absolute("HOME").map(|h| h.join(".local").join("share")))
        .or_else(|| absolute("LOCALAPPDATA"))?;
    Some(base.join("cargo-phurax").join("pki-ca"))
}

/// Tests keep their records in a directory of their own.
#[cfg(test)]
fn ca_records() -> Option<PathBuf> {
    Some(std::env::temp_dir().join(format!("phurax-pki-records-{}", std::process::id())))
}

/// The record of the CA key `pem` in [`ca_records`]: named by the SHA-256
/// of its DER encoding (PEM line breaks do not matter).
fn ca_record(pem: &str) -> Option<PathBuf> {
    use sha2::Digest as _;
    let der = pem_der(pem)?;
    let hex: String = sha2::Sha256::digest(&der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Some(ca_records()?.join(hex))
}

/// Records that the CA key `pem` (in `dir`) is this user's own. An error
/// says why it could not be recorded.
fn record_ca(pem: &str, dir: &Path) -> Result<()> {
    let path = ca_record(pem).context(
        "no directory to record CA keys in (set HOME or XDG_DATA_HOME, or LOCALAPPDATA)",
    )?;
    if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        crate::fsx::create_dir_all(parent)?;
    }
    crate::fsx::create_new(&path, format!("{}\n", dir.display()).as_bytes(), true)
}

/// Whether `pki ca` (or `pki trust-ca`) recorded the CA key `pem`.
fn recorded_ca(pem: &str) -> bool {
    ca_record(pem).is_some_and(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
}

/// The warning for a CA key that may have come with the checkout or may
/// leave with the next commit, so that others can sign certificates this
/// CA's trust accepts.
///
/// In a git work tree: git tracks it, git does not ignore it (`git add -A`
/// would commit it), or git cannot tell (fail closed). These are refused
/// unless `allow` (`--allow-unignored`), as [`not_committable`] refuses to
/// write a key there: a CA key committed to the checkout is one its every
/// reader holds. That git ignores it says nothing about where it came from:
/// a source archive can ship the key with a `.git` that ignores it (F-017).
/// So a key `pki ca` did not record as created by this user (`own`) is
/// warned about wherever it is: it may have come with a downloaded source
/// archive (a crate package, a zip of the repository). Anywhere, a key
/// other users can read is not one `pki ca` wrote (it writes the key for
/// the owner only): warned about too.
fn tracked_ca_key(dir: &Path, own: bool, allow: bool) -> Result<Option<String>> {
    let Ok(dir) = dir.canonicalize() else {
        return Ok(None);
    };
    let key = dir.join("ca.key");
    if let Some((root, git_dir)) = &work_tree(&dir)
        && let Some(problem) = git_provenance(root, git_dir, &key)
    {
        let text = ca_key_problem(&key, &problem);
        if !allow {
            bail!("{text} (--allow-unignored signs with it anyway)");
        }
        return Ok(Some(format!("warning: {text}\n\n")));
    }
    let problem = (!own)
        .then(|| {
            format!(
                "was not created by `cargo-phurax pki ca` for this user (no record in {}): it \
                 may have come with a downloaded source archive, whose every reader can sign \
                 certificates with this CA (if you created it elsewhere and keep it safe, \
                 record it with `cargo-phurax pki trust-ca --dir {}`)",
                ca_records().map_or_else(|| "-".to_string(), |p| p.display().to_string()),
                dir.display()
            )
        })
        .or_else(|| readable_by_others(&key));
    Ok(problem.map(|p| format!("warning: {}\n\n", ca_key_problem(&key, &p))))
}

/// `cargo-phurax pki trust-ca`: records the CA key in `dir` as this user's
/// own (one created with an earlier cargo-phurax, or on another machine),
/// so `pki issue` signs with it without the warning about its origin.
pub fn trust_ca(dir: &Path) -> Result<String> {
    let path = dir.join("ca.key");
    let pem = crate::fsx::read_checkout(&path).with_context(|| {
        format!(
            "cannot read {}",
            crate::term::safe(&path.display().to_string())
        )
    })?;
    CaKey::read(&pem)?;
    let dir = dir
        .canonicalize()
        .with_context(|| format!("cannot read {}", dir.display()))?;
    record_ca(&pem, &dir)?;
    Ok(format!(
        "{} recorded as your own CA key; `cargo-phurax pki issue` signs with it without the \
         warning about its origin.\n",
        crate::term::safe(&path.display().to_string())
    ))
}

/// What [`tracked_ca_key`] says about `key`; names come from the checkout.
fn ca_key_problem(key: &Path, problem: &str) -> String {
    crate::term::safe(&format!(
        "{} {problem}. Trust only a CA you created: create one outside the repository (`pki ca \
         --dir`), trust that one, and keep its key out of the repository and its history.",
        key.display()
    ))
}

/// [`tracked_ca_key`] in the git work tree `root`.
fn git_provenance(root: &Path, git_dir: &Path, key: &Path) -> Option<String> {
    let rel = key.strip_prefix(root).ok()?;
    let problem = match git_tracks(root, git_dir, rel) {
        Some(true) => {
            "is committed to git: it may have come with the checkout, and everyone who can \
             read the repository can sign certificates with this CA"
        }
        Some(false) => match git_ignores(root, git_dir, rel) {
            Some(true) => return None,
            Some(false) => {
                "is in a git work tree and not ignored: `git add -A` would commit it, and \
                 everyone who can read the repository could sign certificates with this CA"
            }
            None => {
                "is in a git work tree and git could not tell whether it ignores it (git \
                 missing, or a repository git refuses): check that it is not committed"
            }
        },
        None => {
            "is in a git work tree and git could not tell whether it tracks it (git missing, \
             or a repository git refuses): it may have come with the checkout"
        }
    };
    Some(problem.to_string())
}

/// The problem with a CA key that other users can read: `pki ca` writes it
/// for the owner only, so it was copied or unpacked from somewhere else.
#[cfg(unix)]
fn readable_by_others(key: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::symlink_metadata(key).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then(|| {
        format!(
            "has mode {mode:03o}, so other users can read it: `pki ca` writes it for the owner \
             only (600), so it was copied or unpacked from somewhere else, and every user who \
             can read it can sign certificates with this CA (`chmod 600` it if you created it)"
        )
    })
}

#[cfg(not(unix))]
fn readable_by_others(_key: &Path) -> Option<String> {
    None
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

/// `cargo-phurax pki ca`: a new root in `dir` (ca.crt, ca.key).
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
    crate::fsx::create_dir_all(dir)?;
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
    let pem = key.serialize_pem();
    create(&key_path, &pem, true)?;
    create(&crt, &cert.pem(), false)?;
    // `pki issue` trusts only keys recorded as created here.
    let note = match dir
        .canonicalize()
        .map_err(anyhow::Error::from)
        .and_then(|d| record_ca(&pem, &d))
    {
        Ok(()) => String::new(),
        Err(e) => format!(
            "note: cannot record the key as yours ({e:#}): `pki issue` will warn about its \
             origin until `cargo-phurax pki trust-ca` records it.\n\n"
        ),
    };
    let algorithm = if classic { "ECDSA P-256" } else { "ML-DSA-65" };
    Ok(format!(
        "{}{note}Internal CA `{name}` ({algorithm}, {days} days):\n\n  {}  trust it: [server.tls] \
         client_ca_file, [rest_clients.<name>.tls] ca_cert\n  {}  keep it offline or in your \
         secret store; it signs every certificate\n\nIssue certificates with `cargo-phurax pki \
         issue <dns-name>`.\n",
        warning.unwrap_or_default(),
        crt.display(),
        key_path.display()
    ))
}

/// `cargo-phurax pki issue`: a certificate for `name`, signed by the CA in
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
    // Regular files of a sane size only: `dir` may be in a checkout someone
    // else wrote, which can point a link anywhere (`/dev/zero`).
    let read = |f: &str| {
        let path = dir.join(f);
        crate::fsx::read_checkout(&path).with_context(|| {
            format!(
                "cannot read {}: create the CA first with `cargo-phurax pki ca`",
                crate::term::safe(&path.display().to_string())
            )
        })
    };
    let ca_cert = read("ca.crt")?;
    let ca_pem = read("ca.key")?;
    let ca_key = CaKey::read(&ca_pem)?;
    let tracked = tracked_ca_key(dir, recorded_ca(&ca_pem), allow_unignored)?;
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
        "{}{}Certificate for {} ({days} days, {}):\n\n  {}\n  {}\n\nAs a server:\n\n[server.tls]\n\
         cert_file = \"{}\"\nkey_file = \"{}\"\n\nAs a client of another Phurax service:\n\n\
         [rest_clients.<name>.tls]\nclient_cert = \"{}\"\nclient_key = \"{}\"\nca_cert = \"{}\"\n\n\
         The service it calls maps it to a principal:\n\n[auth.mtls.clients.<name>]\nname = \
         \"{name}\"\nroles = [\"service\"]\n\nIn Kubernetes, mount both files from a secret; the \
         server reloads them when they change.\n",
        tracked.unwrap_or_default(),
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

    /// A checkout that commits `pki/` laid out as a bare git repository
    /// with `core.fsmonitor` set: git's discovery would run that command
    /// when the CLI asks whether the key is ignored.
    #[cfg(unix)]
    /// A work tree whose git cannot answer (here a `.git` file naming a
    /// missing directory) is no reason to write the key: refused, or
    /// written with a warning when allowed.
    #[test]
    fn keys_are_refused_when_git_cannot_tell() {
        let repo = tmp();
        fs::write(repo.join(".git"), "gitdir: /nonexistent/phurax-test\n").unwrap();
        let dir = repo.join("pki");
        let err = ca(&dir, "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("could not tell"), "{err}");
        assert!(!dir.join("ca.key").exists(), "no key written");
        let out = ca(&dir, "test CA", 30, false, true).unwrap();
        assert!(
            out.contains("warning") && out.contains("could not tell"),
            "{out}"
        );
        // `pki issue` cannot tell where that CA key came from: it refuses,
        // and warns when allowed.
        let err = issue(&dir, "a.internal", &[], Usage::Server, 30, false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("could not tell whether it tracks") && err.contains("--allow-unignored"),
            "{err}"
        );
        assert!(!dir.join("a.internal.key").exists(), "nothing signed");
        let out = issue(&dir, "a.internal", &[], Usage::Server, 30, true).unwrap();
        assert!(
            out.contains("ca.key is in a git work tree and git could not tell whether it tracks"),
            "{out}"
        );
        fs::remove_dir_all(repo).unwrap();
    }

    /// `pki issue` reads the CA only from regular files, and refuses to
    /// sign with a CA key git tracks or does not ignore (a CA that came
    /// with the checkout, whose every reader can sign with it), unless
    /// `--allow-unignored`, which warns instead.
    #[test]
    fn issue_reads_the_ca_from_regular_files_and_refuses_a_committed_ca_key() {
        let dir = tmp();
        ca(&dir, "test CA", 30, false, false).unwrap();
        #[cfg(unix)]
        {
            let linked = tmp();
            std::os::unix::fs::symlink(dir.join("ca.crt"), linked.join("ca.crt")).unwrap();
            std::os::unix::fs::symlink(dir.join("ca.key"), linked.join("ca.key")).unwrap();
            let err = format!(
                "{:#}",
                issue(&linked, "a.internal", &[], Usage::Server, 30, false).unwrap_err()
            );
            assert!(err.contains("symbolic link"), "{err}");
            assert!(!linked.join("a.internal.key").exists());
            fs::remove_dir_all(linked).unwrap();
            // A link to a device, and a FIFO no one writes to: refused
            // before they are opened (no endless read, no hang).
            let odd = tmp();
            std::os::unix::fs::symlink("/dev/zero", odd.join("ca.crt")).unwrap();
            fs::copy(dir.join("ca.key"), odd.join("ca.key")).unwrap();
            let err = format!(
                "{:#}",
                issue(&odd, "a.internal", &[], Usage::Server, 30, false).unwrap_err()
            );
            assert!(err.contains("symbolic link"), "{err}");
            fs::remove_file(odd.join("ca.crt")).unwrap();
            fs::copy(dir.join("ca.crt"), odd.join("ca.crt")).unwrap();
            fs::remove_file(odd.join("ca.key")).unwrap();
            let made = std::process::Command::new("mkfifo")
                .arg(odd.join("ca.key"))
                .status()
                .is_ok_and(|s| s.success());
            if made {
                let err = format!(
                    "{:#}",
                    issue(&odd, "a.internal", &[], Usage::Server, 30, false).unwrap_err()
                );
                assert!(err.contains("not a file"), "{err}");
            }
            assert!(!odd.join("a.internal.key").exists());
            fs::remove_dir_all(odd).unwrap();
        }
        let out = issue(&dir, "b.internal", &[], Usage::Server, 30, false).unwrap();
        assert!(!out.contains("committed"), "{out}");
        fs::remove_dir_all(&dir).unwrap();

        let repo = tmp();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        if !git(&["init", "-q"]) {
            return;
        }
        // The user's global excludes must not decide the outcome.
        let empty = repo.join(".git/no-excludes");
        fs::write(&empty, "").unwrap();
        assert!(git(&[
            "config",
            "core.excludesFile",
            empty.to_str().unwrap()
        ]));
        let pki = repo.join("pki");
        ca(&pki, "test CA", 30, false, true).unwrap();
        // Untracked but not ignored: the next `git add -A` commits it.
        let err = issue(&pki, "c.internal", &[], Usage::Server, 30, false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("ca.key is in a git work tree and not ignored"),
            "{err}"
        );
        assert!(!pki.join("c.internal.key").exists(), "nothing signed");
        let out = issue(&pki, "c.internal", &[], Usage::Server, 30, true).unwrap();
        assert!(
            out.contains("ca.key is in a git work tree and not ignored"),
            "{out}"
        );
        // Ignored and untracked: nothing to warn about.
        fs::write(repo.join(".gitignore"), "/pki/\n").unwrap();
        let out = issue(&pki, "d.internal", &[], Usage::Server, 30, false).unwrap();
        assert!(!out.contains("warning"), "{out}");
        // Committed (as by a checkout that ships its CA): refused even
        // though .gitignore covers it, warned with --allow-unignored.
        assert!(git(&["add", "-f", "pki/ca.key"]));
        let err = issue(&pki, "e.internal", &[], Usage::Server, 30, false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("ca.key is committed to git")
                && err.contains("Trust only a CA you created")
                && err.contains("--allow-unignored"),
            "{err}"
        );
        assert!(!pki.join("e.internal.key").exists(), "nothing signed");
        let out = issue(&pki, "e.internal", &[], Usage::Server, 30, true).unwrap();
        assert!(
            out.starts_with("warning:") && out.contains("ca.key is committed to git"),
            "{out}"
        );
        fs::remove_dir_all(repo).unwrap();
    }

    /// On a case-insensitive file system a committed `pki/CA.KEY` is the
    /// file `pki/ca.key`, and `/pki/` in .gitignore made it look ignored
    /// and untracked (F-015). Any case variant in the index is refused,
    /// for `pki issue` and for `pki ca` writing a key there. The variant is
    /// put into the index only, so this runs on case-sensitive systems too.
    #[test]
    fn a_committed_case_variant_of_the_ca_key_is_refused() {
        let repo = tmp();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        };
        if git(&["init", "-q"]).is_none() {
            return;
        }
        let empty = repo.join(".git/no-excludes");
        fs::write(&empty, "").unwrap();
        assert!(git(&["config", "core.excludesFile", empty.to_str().unwrap()]).is_some());
        fs::write(repo.join(".gitignore"), "/pki/\n/certs/\n").unwrap();
        let pki = repo.join("pki");
        ca(&pki, "test CA", 30, false, false).unwrap();
        issue(&pki, "a.internal", &[], Usage::Server, 30, false).unwrap();
        let blob = git(&["hash-object", "-w", "pki/ca.key"]).unwrap();
        let cacheinfo = format!("100644,{blob},pki/CA.KEY");
        assert!(git(&["update-index", "--add", "--cacheinfo", &cacheinfo]).is_some());
        let err = issue(&pki, "b.internal", &[], Usage::Server, 30, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ca.key is committed to git"), "{err}");
        assert!(!pki.join("b.internal.key").exists(), "nothing signed");

        // `pki ca` into a directory where git tracks `Ca.Key`.
        assert!(
            git(&[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{blob},certs/Ca.Key")
            ])
            .is_some()
        );
        let certs = repo.join("certs");
        let err = ca(&certs, "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("git tracks a file of this name"), "{err}");
        assert!(!certs.join("ca.key").exists(), "no key written");
        // A name git would read as a glob matches nothing else.
        assert_eq!(
            git_tracks(
                &repo.canonicalize().unwrap(),
                &repo.join(".git"),
                Path::new("pki/*.KEY")
            ),
            Some(false)
        );
        fs::remove_dir_all(repo).unwrap();
    }

    #[test]
    fn a_planted_git_directory_runs_nothing() {
        let has_git = std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_git {
            return;
        }
        let plant = |pki: &Path, marker: &Path| {
            fs::create_dir_all(pki.join("objects")).unwrap();
            fs::create_dir_all(pki.join("refs/heads")).unwrap();
            fs::write(pki.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            fs::write(
                pki.join("config"),
                format!(
                    "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = ..\n\t\
                     fsmonitor = \"touch {}\"\n",
                    marker.display()
                ),
            )
            .unwrap();
        };
        // Outside any work tree: the planted directory is the only "repository".
        let outside = tmp();
        let marker = outside.join("MARKER");
        plant(&outside.join("pki"), &marker);
        ca(&outside.join("pki"), "test CA", 30, false, false).unwrap();
        assert!(!marker.exists(), "fsmonitor of a planted pki/ ran");

        // Inside a real work tree: its own .git is used, never pki/.
        let repo = tmp();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        assert!(git(&["init", "-q"]));
        let empty = repo.join(".git/no-excludes");
        fs::write(&empty, "").unwrap();
        assert!(git(&[
            "config",
            "core.excludesFile",
            empty.to_str().unwrap()
        ]));
        let marker = repo.join("MARKER");
        plant(&repo.join("pki"), &marker);
        let err = ca(&repo.join("pki"), "test CA", 30, false, false).unwrap_err();
        assert!(err.to_string().contains("not ignored"), "{err}");
        assert!(!marker.exists(), "fsmonitor of a planted pki/ ran");
        fs::remove_dir_all(outside).unwrap();
        fs::remove_dir_all(repo).unwrap();
    }

    #[test]
    fn keys_stay_out_of_docker_build_contexts() {
        let project = tmp();
        fs::write(project.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        fs::write(project.join("Dockerfile"), "FROM scratch\nCOPY . .\n").unwrap();
        let dir = project.join("pki");
        let err = ca(&dir, "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no .dockerignore"), "{err}");
        assert!(!dir.join("ca.key").exists());
        // A .dockerignore that misses the key.
        fs::write(project.join(".dockerignore"), "/target\n").unwrap();
        let err = ca(&dir, "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not exclude"), "{err}");
        // The scaffolded one covers it.
        fs::write(
            project.join(".dockerignore"),
            include_str!("../templates/dockerignore"),
        )
        .unwrap();
        ca(&dir, "test CA", 30, false, false).unwrap();
        issue(&dir, "api.internal", &[], Usage::Both, 30, false).unwrap();
        fs::remove_dir_all(project).unwrap();
    }

    /// Patterns full of `*` or `**/` take time in proportion to their size,
    /// not exponential in it, and still match as before.
    #[test]
    fn glob_matching_is_bounded_and_correct() {
        let start = std::time::Instant::now();
        let stars = format!("{}x", "*".repeat(2000));
        assert!(!docker_ignores(&stars, "pki/ca.key"));
        let deep = format!("{}nomatch", "**/".repeat(3000));
        assert!(!docker_ignores(&deep, "pki/ca.key"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        for (rules, rel, want) in [
            ("*.key", "ca.key", true),
            ("**/*.key", "pki/ca.key", true),
            ("pki", "pki/ca.key", true),
            ("/pki/", "pki/ca.key", true),
            ("p?i/*.k*y", "pki/ca.key", true),
            ("a*b*c", "aXbYc", true),
            ("a*b*c", "aXbY", false),
            ("**/sub/**/c?.key", "x/sub/y/z/ca.key", true),
            ("**/sub/**/c?.key", "x/sub/ca.key", true),
            ("**/sub/**/c?.key", "x/other/ca.key", false),
            ("*.key\n!ca.key", "ca.key", false),
            ("*.pem", "pki/ca.key", false),
        ] {
            assert_eq!(docker_ignores(rules, rel), want, "{rules} {rel}");
        }
    }

    /// File names in the error come from the checkout: control characters
    /// in them are written as visible escapes.
    #[cfg(unix)]
    #[test]
    fn file_names_in_problems_are_escaped() {
        let project = tmp();
        fs::write(project.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        fs::write(project.join("Dockerfile.\u{1b}]0;T\u{7}"), "FROM scratch\n").unwrap();
        let err = ca(&project.join("pki"), "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no .dockerignore"), "{err}");
        assert!(!err.contains('\u{1b}') && !err.contains('\u{7}'), "{err}");
        assert!(err.contains("Dockerfile.\\u{1b}]0;T\\u{7}"), "{err}");
        let warning = ca(&project.join("pki"), "test CA", 30, false, true).unwrap();
        assert!(!warning.contains('\u{1b}'), "{warning}");
        fs::remove_dir_all(project).unwrap();
    }

    /// BuildKit uses `<Dockerfile>.dockerignore` in place of `.dockerignore`:
    /// a good `.dockerignore` does not help when that file misses the key.
    #[test]
    fn dockerfile_specific_ignore_files_are_checked_too() {
        let project = tmp();
        fs::write(project.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        fs::write(project.join("Dockerfile"), "FROM scratch\nCOPY . .\n").unwrap();
        fs::write(project.join(".dockerignore"), "/pki/\n").unwrap();
        fs::write(project.join("Dockerfile.dockerignore"), "/target\n").unwrap();
        let dir = project.join("pki");
        let err = ca(&dir, "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Dockerfile.dockerignore does not exclude"),
            "{err}"
        );
        assert!(!dir.join("ca.key").exists());
        // A second Dockerfile with no ignore file of its own and no
        // .dockerignore to fall back on.
        fs::write(project.join("Dockerfile.dockerignore"), "/pki/\n").unwrap();
        fs::remove_file(project.join(".dockerignore")).unwrap();
        fs::write(project.join("prod.Dockerfile"), "FROM scratch\nCOPY . .\n").unwrap();
        let err = ca(&dir, "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("prod.Dockerfile") && err.contains("no .dockerignore"),
            "{err}"
        );
        // Each Dockerfile covered by its own ignore file.
        fs::write(project.join("prod.Dockerfile.dockerignore"), "**/*.key\n").unwrap();
        ca(&dir, "test CA", 30, false, false).unwrap();
        fs::remove_dir_all(project).unwrap();
    }

    /// `docker build -f docker/Dockerfile .`: the Dockerfile sits in a
    /// subdirectory, the context is the project. BuildKit takes
    /// `docker/Dockerfile.dockerignore` in place of `./.dockerignore`.
    #[test]
    fn dockerfiles_in_subdirectories_built_from_the_project() {
        let project = tmp();
        fs::write(project.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        fs::create_dir_all(project.join("docker")).unwrap();
        fs::write(
            project.join("docker/Dockerfile"),
            "FROM scratch\nCOPY . .\n",
        )
        .unwrap();
        let dir = project.join("pki");
        // No ignore file anywhere: the project as context copies the key.
        let err = ca(&dir, "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("docker build -f docker/Dockerfile") && err.contains("no .dockerignore"),
            "{err}"
        );
        assert!(!dir.join("ca.key").exists());
        // The ignore file next to the Dockerfile wins over the project's.
        fs::write(project.join(".dockerignore"), "/pki/\n").unwrap();
        fs::write(project.join("docker/Dockerfile.dockerignore"), "/target\n").unwrap();
        let err = ca(&dir, "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Dockerfile.dockerignore does not exclude it (as pki/ca.key)")
                && err.contains("BuildKit"),
            "{err}"
        );
        assert!(!dir.join("ca.key").exists());
        // Its paths are relative to the context, not to docker/.
        fs::write(project.join("docker/Dockerfile.dockerignore"), "/pki/\n").unwrap();
        ca(&dir, "test CA", 30, false, false).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        // Without its own ignore file the project's .dockerignore applies.
        fs::remove_file(project.join("docker/Dockerfile.dockerignore")).unwrap();
        ca(&dir, "test CA", 30, false, false).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        // That one must exclude the key too.
        fs::write(project.join(".dockerignore"), "/target\n").unwrap();
        let err = ca(&dir, "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains(".dockerignore does not exclude"), "{err}");
        // Dockerfiles under target/ or node_modules/ are not looked at.
        fs::remove_dir_all(project.join("docker")).unwrap();
        fs::remove_file(project.join(".dockerignore")).unwrap();
        for d in ["target/x", "node_modules/y"] {
            fs::create_dir_all(project.join(d)).unwrap();
            fs::write(project.join(d).join("Dockerfile"), "FROM scratch\n").unwrap();
        }
        ca(&dir, "test CA", 30, false, false).unwrap();
        fs::remove_dir_all(project).unwrap();
    }

    /// A Dockerfile in a directory on the key's path, above the nearest
    /// one with an ignore file, is checked as well.
    #[test]
    fn every_context_on_the_keys_path_is_checked() {
        let project = tmp();
        fs::write(project.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        fs::write(project.join("Dockerfile"), "FROM scratch\nCOPY . .\n").unwrap();
        fs::create_dir_all(project.join("app")).unwrap();
        fs::write(project.join("app/.dockerignore"), "/pki/\n").unwrap();
        let dir = project.join("app/pki");
        let err = ca(&dir, "test CA", 30, false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no .dockerignore"), "{err}");
        fs::write(project.join(".dockerignore"), "**/*.key\n").unwrap();
        ca(&dir, "test CA", 30, false, false).unwrap();
        fs::remove_dir_all(project).unwrap();
    }

    #[test]
    fn dockerfile_names() {
        for yes in [
            "Dockerfile",
            "Containerfile",
            "Dockerfile.prod",
            "prod.Dockerfile",
            "a.dockerfile",
        ] {
            assert!(is_dockerfile(yes), "{yes}");
        }
        for no in [
            "Dockerfile.dockerignore",
            ".dockerignore",
            "Cargo.toml",
            "dockerfiles.md",
        ] {
            assert!(!is_dockerfile(no), "{no}");
        }
    }

    #[test]
    fn dockerignore_rules() {
        assert!(docker_ignores("pki", "pki/ca.key"));
        assert!(docker_ignores("/pki/", "pki/ca.key"));
        assert!(docker_ignores("**/*.key", "pki/ca.key"));
        assert!(docker_ignores("**/*.key", "ca.key"));
        assert!(!docker_ignores("*.key", "pki/ca.key"));
        assert!(docker_ignores("pki/*", "pki/ca.key"));
        assert!(!docker_ignores("pki\n!pki/ca.key", "pki/ca.key"));
        assert!(!docker_ignores("# pki\n/target", "pki/ca.key"));
        assert!(docker_ignores("p?i", "pki/x.key"));
    }

    /// Classes and escapes are glob syntax for Docker (moby/patternmatcher),
    /// not plain characters: a negation with a class re-includes the key.
    #[test]
    fn dockerignore_classes_and_escapes_match_like_docker() {
        for (rules, rel, want) in [
            ("/pki/\n![c]a.key", "pki/ca.key", true),
            ("/pki/\n!pki/[c]a.key", "pki/ca.key", false),
            // A negated class can match `/` in Docker: taken to include
            // again, whether or not it matches the key's own name.
            ("/pki/\n!pki/[^x]a.key", "pki/ca.key", false),
            ("/pki/\n!pki/[^c]a.key", "pki/ca.key", false),
            ("[p]ki", "pki/ca.key", true),
            ("[a-p]ki/*.key", "pki/ca.key", true),
            // `\k` is no literal `k` in Docker's regexp: never trusted.
            ("p\\ki", "pki/ca.key", false),
            ("p\\-ki", "p-ki/ca.key", true),
            ("\\*", "pki/ca.key", false),
            // A comment only at the start of the line.
            ("  # x\npki", "pki/ca.key", true),
            ("\u{feff}pki", "pki/ca.key", true),
            ("pki/../pki", "pki/ca.key", true),
            // What the CLI cannot read: never trusted to exclude, always
            // taken to include again.
            ("[pki", "pki/ca.key", false),
            ("pki\n![[:alpha:]]ki", "pki/ca.key", false),
            ("pki\n!pk**", "pki/ca.key", false),
        ] {
            assert_eq!(docker_ignores(rules, rel), want, "{rules:?} {rel}");
        }
    }

    /// Docker reads a pattern as a Go regexp: a negated class there also
    /// matches `/` (`!pki[^x]ca.key` includes `pki/ca.key` again), and `\a`
    /// is BEL, not `a` (`pki/c\a.key` does not exclude `pki/ca.key`). The
    /// CLI does not guess: such a line never excludes and always includes
    /// again.
    #[test]
    fn dockerignore_regexp_differences_fail_closed() {
        for (rules, rel, want) in [
            ("/pki/\n!pki[^x]ca.key", "pki/ca.key", false),
            ("pki/c\\a.key", "pki/ca.key", false),
            ("pki/c\\d.key", "pki/c1.key", false),
            ("**/*\\.key", "pki/ca.key", true),
            ("pki\\/ca.key\n/pki/", "pki/ca.key", true),
            ("/pki/\n!pki\\/ca.key", "pki/ca.key", false),
        ] {
            assert_eq!(docker_ignores(rules, rel), want, "{rules:?} {rel}");
        }
        let project = tmp();
        fs::write(project.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        fs::write(project.join("Dockerfile"), "FROM scratch\nCOPY . .\n").unwrap();
        let dir = project.join("pki");
        for rules in ["/pki/\n!pki[^x]ca.key\n", "pki/c\\a.key\n"] {
            fs::write(project.join(".dockerignore"), rules).unwrap();
            let err = ca(&dir, "test CA", 30, false, false)
                .unwrap_err()
                .to_string();
            assert!(err.contains("does not exclude"), "{rules:?}: {err}");
            assert!(!dir.join("ca.key").exists());
        }
        fs::remove_dir_all(project).unwrap();
    }

    /// A CA key `pki ca` did not create for this user (a downloaded source
    /// archive) is warned about; one it created signs without a warning,
    /// also in a Cargo project outside git. One other users can read (not
    /// as `pki ca` wrote it) is warned about either way.
    #[test]
    fn issue_warns_about_a_ca_of_unknown_origin_outside_git() {
        let project = tmp();
        fs::write(project.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        let dir = project.join("pki");
        ca(&dir, "test CA", 30, false, false).unwrap();
        let out = issue(&dir, "a.internal", &[], Usage::Server, 30, false).unwrap();
        assert!(!out.contains("warning"), "{out}");
        forget_record(&dir);
        let out = issue(&dir, "a2.internal", &[], Usage::Server, 30, false).unwrap();
        assert!(
            out.starts_with("warning:") && out.contains("not created by `cargo-phurax pki ca`"),
            "{out}"
        );
        // `pki trust-ca` records a key the developer vouches for.
        assert!(trust_ca(&dir).unwrap().contains("recorded"));
        let out = issue(&dir, "a3.internal", &[], Usage::Server, 30, false).unwrap();
        assert!(!out.contains("warning"), "{out}");
        fs::remove_dir_all(project).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tmp();
            ca(&dir, "test CA", 30, false, false).unwrap();
            let out = issue(&dir, "b.internal", &[], Usage::Server, 30, false).unwrap();
            assert!(!out.contains("warning"), "{out}");
            fs::set_permissions(dir.join("ca.key"), fs::Permissions::from_mode(0o644)).unwrap();
            let out = issue(&dir, "c.internal", &[], Usage::Server, 30, false).unwrap();
            assert!(
                out.starts_with("warning:") && out.contains("other users can read it"),
                "{out}"
            );
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// Removes the record `pki ca` kept of the key in `dir`: the key is
    /// then one that came from elsewhere (an archive).
    fn forget_record(dir: &Path) {
        let key = fs::read_to_string(dir.join("ca.key")).unwrap();
        fs::remove_file(ca_record(&key).unwrap()).unwrap();
    }

    /// A source archive ships `pki/ca.key` (mode 600) and a planted `.git`
    /// that ignores `pki/` and tracks nothing: git status alone said the
    /// key is the developer's own, and `pki issue` signed without a
    /// warning (F-017). The key `pki ca` created in the same layout signs
    /// without one.
    #[test]
    fn a_planted_git_does_not_vouch_for_an_archive_ca_key() {
        let repo = tmp();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        if !git(&["init", "-q"]) {
            return;
        }
        let empty = repo.join(".git/no-excludes");
        fs::write(&empty, "").unwrap();
        assert!(git(&[
            "config",
            "core.excludesFile",
            empty.to_str().unwrap()
        ]));
        fs::write(repo.join(".git/info/exclude"), "/pki/\n").unwrap();
        let pki = repo.join("pki");
        // The developer's own CA: no warning.
        ca(&pki, "test CA", 30, false, false).unwrap();
        let out = issue(&pki, "own.internal", &[], Usage::Server, 30, false).unwrap();
        assert!(!out.contains("warning"), "{out}");
        // The archive's CA: same files and mode, but not created here.
        forget_record(&pki);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(pki.join("ca.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
        let out = issue(&pki, "svc.internal", &[], Usage::Server, 30, false).unwrap();
        assert!(
            out.starts_with("warning:")
                && out.contains("not created by `cargo-phurax pki ca`")
                && out.contains("Trust only a CA you created"),
            "{out}"
        );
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

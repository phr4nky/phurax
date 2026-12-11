//! File output that does not follow symbolic links.
//!
//! The CLI runs inside project checkouts, and a checkout may come from
//! someone else: git stores symbolic links. A link committed as
//! `sbom.cdx.json`, `kubernetes.yaml`, `pki` or `.claude/skills/phurax/…`
//! would otherwise make a fixed-name output overwrite whatever file it
//! points to (a shell rc file, `authorized_keys`).
//!
//! Rules, for every file the CLI writes:
//! - a relative path must not pass through a symbolic link anywhere (the
//!   checkout controls those components); an absolute path is the user's own
//!   choice, so only its last component is checked;
//! - the file itself must not be a symbolic link;
//! - contents go to a new temporary file in the same directory, which then
//!   replaces the target (`rename` replaces a link, it never follows it), so
//!   a reader never sees a half-written file either.

use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};

fn is_link(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn refuse(path: &Path, link: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "refusing to write {}: {} is a symbolic link (a checkout can point it anywhere). Remove \
         the link, or pass an absolute path you chose yourself",
        path.display(),
        link.display()
    )
}

/// Fails if `path` is a symbolic link, or, for a relative path, if any of
/// its directories is one.
pub fn check(path: &Path) -> Result<()> {
    if path.is_relative() {
        let mut prefix = PathBuf::new();
        for c in path.components() {
            prefix.push(c);
            if matches!(c, Component::Normal(_)) && is_link(&prefix) {
                return Err(refuse(path, &prefix));
            }
        }
    } else if is_link(path) {
        return Err(refuse(path, path));
    }
    Ok(())
}

/// `fs::create_dir_all` that refuses symbolic links on the way.
pub fn create_dir_all(dir: impl AsRef<Path>) -> Result<()> {
    let dir = dir.as_ref();
    check(dir)?;
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    // A link created in between is caught here.
    check(dir)?;
    if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        bail!("{} is not a directory", dir.display());
    }
    Ok(())
}

fn random_suffix() -> Result<String> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Writes `contents` to `path` without following a symbolic link: a new
/// temporary file next to it replaces it.
pub fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> Result<()> {
    let path = path.as_ref();
    check(path)?;
    let name = path
        .file_name()
        .with_context(|| format!("{} is not a file name", path.display()))?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        name.to_string_lossy(),
        random_suffix()?
    ));
    let result = (|| -> Result<()> {
        // create_new: never an existing file, never through a link.
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("cannot write {}", path.display()))?;
        file.write_all(contents.as_ref())
            .with_context(|| format!("cannot write {}", path.display()))?;
        file.sync_all().ok();
        // Checked again right before the swap.
        check(path)?;
        fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Creates a file that must not exist yet (never through a link); with
/// `secret`, readable by the owner only.
pub fn create_new(path: &Path, contents: &[u8], secret: bool) -> Result<()> {
    check(path)?;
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
    file.write_all(contents)
        .with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// Runs `f` with the working directory set to a fresh directory.
    /// Tests that change the working directory share one lock.
    pub(crate) fn in_dir<T>(f: impl FnOnce(&Path) -> T) -> T {
        let _guard = crate::CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let before = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir.path()).unwrap();
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(dir.path())));
        std::env::set_current_dir(before).unwrap();
        out.unwrap_or_else(|p| std::panic::resume_unwind(p))
    }

    #[test]
    fn never_writes_through_a_link() {
        in_dir(|root| {
            let victim = root.join("victim");
            fs::write(&victim, "keep").unwrap();
            // The output itself is a link.
            symlink(&victim, "sbom.cdx.json").unwrap();
            let err = write(Path::new("sbom.cdx.json"), "bom").unwrap_err();
            assert!(err.to_string().contains("symbolic link"), "{err}");
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
            // A directory on the way is a link.
            let elsewhere = root.join("elsewhere");
            fs::create_dir(&elsewhere).unwrap();
            symlink(&elsewhere, "out").unwrap();
            assert!(write(Path::new("out/x.json"), "x").is_err());
            assert!(create_dir_all(Path::new("out/sub")).is_err());
            assert!(create_new(Path::new("out/ca.key"), b"k", true).is_err());
            assert!(!elsewhere.join("x.json").exists());
            assert!(!elsewhere.join("sub").exists());
            assert!(!elsewhere.join("ca.key").exists());
            // An absolute path to a link is refused too.
            assert!(write(root.join("sbom.cdx.json"), "bom").is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        });
    }

    #[test]
    fn writes_replaces_and_leaves_no_temporary_file() {
        in_dir(|root| {
            write(Path::new("a.json"), "1").unwrap();
            write(Path::new("a.json"), "2").unwrap();
            assert_eq!(fs::read_to_string("a.json").unwrap(), "2");
            create_dir_all(Path::new("d/e")).unwrap();
            write(Path::new("d/e/f.txt"), "x").unwrap();
            write(root.join("abs.txt"), "y").unwrap();
            assert_eq!(fs::read_to_string(root.join("abs.txt")).unwrap(), "y");
            let names: Vec<_> = fs::read_dir(".")
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
            create_new(Path::new("k.key"), b"k", true).unwrap();
            assert!(create_new(Path::new("k.key"), b"k", true).is_err());
        });
    }
}

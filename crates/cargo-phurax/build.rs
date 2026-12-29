//! Records the commit cargo-phurax is built from (`PHURAX_GIT_REV`), so
//! `cargo-phurax new` pins new projects to the same Phurax source.
//!
//! Reads the git files of the Phurax checkout directly; runs no git. Only a
//! checkout of Phurax itself counts: `crates/phurax/Cargo.toml` next to this
//! crate and `.git` at the workspace root (a `cargo install --git` checkout
//! has both). A build from a package (crates.io, a vendored copy) records
//! nothing, and new projects take the same version from crates.io.

use std::fs;
use std::path::{Path, PathBuf};

fn is_rev(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The git directory of `root/.git` (a directory, or a `gitdir:` file of a
/// worktree), and the common directory that holds the refs.
fn git_dirs(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let dot = root.join(".git");
    let meta = fs::symlink_metadata(&dot).ok()?;
    let git = if meta.is_dir() {
        dot
    } else if meta.is_file() {
        let text = fs::read_to_string(&dot).ok()?;
        let path = PathBuf::from(text.trim().strip_prefix("gitdir:")?.trim());
        if path.is_absolute() {
            path
        } else {
            root.join(path)
        }
    } else {
        return None;
    };
    let common = match fs::read_to_string(git.join("commondir")) {
        Ok(c) => {
            let c = PathBuf::from(c.trim());
            if c.is_absolute() { c } else { git.join(c) }
        }
        Err(_) => git.clone(),
    };
    Some((git, common))
}

fn resolve(git: &Path, common: &Path, watch: &mut Vec<PathBuf>) -> Option<String> {
    watch.push(git.join("HEAD"));
    let head = fs::read_to_string(git.join("HEAD")).ok()?;
    let head = head.trim();
    if is_rev(head) {
        return Some(head.to_ascii_lowercase());
    }
    let name = head.strip_prefix("ref:")?.trim();
    if !name.starts_with("refs/") || name.split('/').any(|p| p == ".." || p.is_empty()) {
        return None;
    }
    for dir in [git, common] {
        let file = dir.join(name);
        watch.push(file.clone());
        if let Ok(v) = fs::read_to_string(&file)
            && is_rev(v.trim())
        {
            return Some(v.trim().to_ascii_lowercase());
        }
    }
    watch.push(common.join("packed-refs"));
    let packed = fs::read_to_string(common.join("packed-refs")).ok()?;
    packed.lines().find_map(|l| {
        let (rev, r) = l.split_once(' ')?;
        (r == name && is_rev(rev)).then(|| rev.to_ascii_lowercase())
    })
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=PHURAX_GIT_REV");
    if let Ok(rev) = std::env::var("PHURAX_GIT_REV") {
        if is_rev(&rev) {
            println!("cargo:rustc-env=PHURAX_GIT_REV={rev}");
        }
        return;
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let Some(root) = manifest.parent().and_then(Path::parent) else {
        return;
    };
    if !root.join("crates/phurax/Cargo.toml").is_file() {
        return;
    }
    let Some((git, common)) = git_dirs(root) else {
        return;
    };
    let mut watch = Vec::new();
    let rev = resolve(&git, &common, &mut watch);
    // Only files that exist: cargo reruns on a missing one every time.
    for w in watch.iter().filter(|w| w.is_file()) {
        println!("cargo:rerun-if-changed={}", w.display());
    }
    if let Some(rev) = rev {
        println!("cargo:rustc-env=PHURAX_GIT_REV={rev}");
    }
}

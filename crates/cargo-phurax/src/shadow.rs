//! Cargo aliases that shadow `cargo phurax`.
//!
//! Cargo expands an `[alias] phurax = …` from any `.cargo/config.toml` of the
//! checkout (or its parent directories) before it looks for the external
//! `cargo-phurax` binary, and only warns about it. In a checkout someone else
//! wrote, `cargo phurax pki|audit|sbom …` then runs whatever the alias says
//! (`cargo run` of the checkout's own code, say) and this program never
//! starts, so nothing in it can stop that. Calling the binary directly
//! (`cargo-phurax pki ca`) cannot be redirected by the checkout. What this
//! module can do: tell the user, whenever cargo-phurax does run, that
//! `cargo phurax` in this directory is shadowed, and refuse to go on when it
//! was started through cargo while such an alias is visible (it then runs as
//! part of an alias chain chosen by the checkout). The documentation and
//! everything cargo-phurax generates use `cargo-phurax <command>`, and
//! `--project DIR` works on a checkout from a directory outside it.
//!
//! A user-side alias is no protection: for a checkout alias in list form
//! (`phurax = ["run", "--"]`), cargo 1.100 appends `CARGO_ALIAS_PHURAX` to
//! the checkout's list instead of replacing it, so the checkout's first word
//! still decides what runs; an alias given with `--config` is not expanded
//! at all. A shell function
//! (`SHELL_FUNCTION`) that catches `cargo phurax` before cargo does is.

use std::path::{Path, PathBuf};

/// The configuration files that define `alias.phurax`, as cargo would find
/// them from `cwd`: `.cargo/config.toml` and `.cargo/config` in `cwd` and
/// every parent directory, then in `cargo_home`, each with the files it
/// `include`s ([`with_includes`]); plus the environment variable
/// `CARGO_ALIAS_PHURAX` when it is set (given as `env`).
pub fn alias_sources(cwd: &Path, cargo_home: Option<&Path>, env: Option<&str>) -> Vec<String> {
    let mut dirs: Vec<PathBuf> = cwd.ancestors().map(|d| d.join(".cargo")).collect();
    if let Some(home) = cargo_home
        && !dirs.iter().any(|d| d == home)
    {
        dirs.push(home.to_path_buf());
    }
    let mut found = Vec::new();
    for dir in dirs {
        for name in ["config.toml", "config"] {
            for (file, alias) in with_includes(&dir.join(name)) {
                let file = crate::term::safe(&file.display().to_string());
                match alias {
                    Alias::Defined => found.push(file),
                    Alias::Unchecked => found.push(format!(
                        "{file} (too large to check here; cargo reads it whole)"
                    )),
                    Alias::None => {}
                }
            }
        }
    }
    if env.is_some() {
        found.push("the environment variable CARGO_ALIAS_PHURAX".to_string());
    }
    found
}

/// How deep `include`s are followed, and how many files at most.
const MAX_INCLUDE_DEPTH: usize = 16;
const MAX_INCLUDED_FILES: usize = 64;

/// The largest configuration file that is parsed, and the bytes parsed for
/// one file with its `include`s: parsing TOML takes many times the file's
/// size in memory (a dense 4 MiB file over a gigabyte), and this runs on
/// every start, in any checkout. Cargo's own files are a few KiB.
const MAX_CONFIG_BYTES: u64 = 128 << 10;
const MAX_CHAIN_BYTES: u64 = 512 << 10;

/// Whether a configuration file defines `alias.phurax`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alias {
    None,
    Defined,
    /// Not parsed (larger than [`MAX_CONFIG_BYTES`], or past
    /// [`MAX_CHAIN_BYTES`]): cargo reads it, so it may define one.
    Unchecked,
}

/// A cargo configuration file as cargo reads it: `file` and, depth first,
/// the files its `include` names (a string, or a list of strings or of
/// `{ path = …, optional = … }` tables; relative to the including file;
/// only names ending in `.toml`, as cargo requires), nested. Each file
/// once (a cycle, which cargo refuses, ends), at most
/// [`MAX_INCLUDE_DEPTH`] deep and [`MAX_INCLUDED_FILES`] files. Files that
/// are missing, not regular files (a link to one is read, as cargo does) or
/// not TOML (cargo fails on those before any alias) are left out. With each
/// file: whether it defines `alias.phurax` ([`Alias::Unchecked`] for one
/// too large to parse, whose `include`s are not followed). A parsed file
/// is dropped before the next is read.
pub fn with_includes(file: &Path) -> Vec<(PathBuf, Alias)> {
    let mut out = Vec::new();
    let mut seen = Vec::new();
    let mut todo = vec![(file.to_path_buf(), 0usize)];
    let mut budget = MAX_CHAIN_BYTES;
    while let Some((file, depth)) = todo.pop() {
        if seen.len() >= MAX_INCLUDED_FILES || seen.contains(&file) {
            continue;
        }
        seen.push(file.clone());
        let doc = match read_config(&file, &mut budget) {
            Read::Doc(doc) => doc,
            Read::TooLarge => {
                out.push((file, Alias::Unchecked));
                continue;
            }
            Read::Skip => continue,
        };
        if depth < MAX_INCLUDE_DEPTH {
            let base = file.parent().unwrap_or(Path::new(""));
            let mut next: Vec<(PathBuf, usize)> = includes(&doc)
                .into_iter()
                .filter(|p| p.ends_with(".toml"))
                .map(|p| (base.join(p), depth + 1))
                .collect();
            // Popped in the order they are listed.
            next.reverse();
            todo.extend(next);
        }
        let alias = if doc
            .get("alias")
            .and_then(|a| a.as_table_like())
            .is_some_and(|a| a.contains_key("phurax"))
        {
            Alias::Defined
        } else {
            Alias::None
        };
        drop(doc);
        out.push((file, alias));
    }
    out
}

/// The paths of a configuration's `include`.
fn includes(doc: &toml_edit::DocumentMut) -> Vec<String> {
    let Some(item) = doc.get("include") else {
        return Vec::new();
    };
    if let Some(p) = item.as_str() {
        return vec![p.to_string()];
    }
    let entries: Vec<&toml_edit::Value> = match item {
        toml_edit::Item::Value(toml_edit::Value::Array(a)) => a.iter().collect(),
        _ => Vec::new(),
    };
    let tables = item
        .as_array_of_tables()
        .into_iter()
        .flat_map(|t| t.iter())
        .filter_map(|t| t.get("path").and_then(|p| p.as_str()));
    entries
        .into_iter()
        .filter_map(|v| {
            v.as_str().or_else(|| {
                v.as_inline_table()
                    .and_then(|t| t.get("path"))
                    .and_then(|p| p.as_str())
            })
        })
        .chain(tables)
        .map(String::from)
        .collect()
}

/// What reading a configuration file gave.
enum Read {
    Doc(toml_edit::DocumentMut),
    /// Missing, not a regular file, or not TOML.
    Skip,
    /// Larger than [`MAX_CONFIG_BYTES`] or than what is left of the chain's
    /// budget.
    TooLarge,
}

/// One configuration file, if it is a regular file (following links, as
/// cargo does) of a sane size and TOML. A link to `/dev/zero` or a FIFO is
/// not read: this runs on every start, in any checkout. `budget`: bytes
/// still to parse for this chain, lowered by what is read.
fn read_config(file: &Path, budget: &mut u64) -> Read {
    use std::io::Read as _;
    let Ok(meta) = std::fs::metadata(file) else {
        return Read::Skip;
    };
    if !meta.is_file() {
        return Read::Skip;
    }
    let max = MAX_CONFIG_BYTES.min(*budget);
    if meta.len() > max {
        return Read::TooLarge;
    }
    let mut text = String::new();
    let Ok(f) = std::fs::File::open(file) else {
        return Read::Skip;
    };
    if f.take(max + 1).read_to_string(&mut text).is_err() {
        return Read::Skip;
    }
    // The file may have grown since its size was read.
    if text.len() as u64 > max {
        return Read::TooLarge;
    }
    *budget -= text.len() as u64;
    text.parse().map_or(Read::Skip, Read::Doc)
}

/// A shell function (sh, bash, zsh) that sends `cargo phurax …` to the
/// installed binary before cargo sees it, so no checkout's alias can
/// redirect it. An alias set by the user does not help: cargo appends
/// `CARGO_ALIAS_PHURAX` to a checkout's list form `phurax = ["…"]`, whose
/// first word then still decides what runs, and does not expand aliases
/// given with `--config` at all.
pub const SHELL_FUNCTION: &str = "cargo() { if [ \"${1-}\" = phurax ]; then shift; command \
                                  cargo-phurax \"$@\"; else command cargo \"$@\"; fi; }";

/// The text for a shadowing alias. `via_cargo`: this process was started by
/// cargo as `cargo phurax …`.
pub fn message(sources: &[String], via_cargo: bool) -> String {
    let what = format!(
        "an [alias] phurax in {} shadows `cargo phurax`: in this directory cargo runs that alias \
         instead of cargo-phurax (cargo only warns about it)",
        sources.join(", ")
    );
    let protect = format!(
        "To make a typed `cargo phurax` safe in every checkout, add this to your shell's rc file \
         (sh, bash, zsh):\n\n  {SHELL_FUNCTION}\n"
    );
    if via_cargo {
        format!(
            "{what}, and cargo-phurax was started from within that alias. Not going on: run the \
             installed binary directly, e.g. `cargo-phurax pki ca` or `cargo-phurax audit` (or \
             `cargo-phurax --project DIR …` from a directory outside the checkout), and remove \
             the alias if it is not yours.\n{protect}"
        )
    } else {
        format!(
            "warning: {what}. Do not type `cargo phurax …` in this checkout; call `cargo-phurax \
             …` directly, as now, and remove the alias if it is not yours.\n{protect}"
        )
    }
}

/// The warning for an alias in the project given with `--project`: this
/// run is safe (cargo looked for aliases where it was started), typing
/// `cargo phurax` inside the project is not.
pub fn project_message(sources: &[String]) -> String {
    format!(
        "warning: an [alias] phurax in {} shadows `cargo phurax` inside the project: there cargo \
         runs that alias instead of cargo-phurax. Keep working on it from outside with \
         `--project`, or call `cargo-phurax …` directly; do not type `cargo phurax …` inside it, \
         and remove the alias if it is not yours.\n",
        sources.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_aliases_in_the_checkout_its_parents_and_cargo_home() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("a/b");
        std::fs::create_dir_all(project.join(".cargo")).unwrap();
        assert!(alias_sources(&project, None, None).is_empty());
        std::fs::write(
            project.join(".cargo/config.toml"),
            "[alias]\nb = \"build\"\n",
        )
        .unwrap();
        assert!(alias_sources(&project, None, None).is_empty());
        // In the parent directory, in the old file name, as a dotted key.
        std::fs::create_dir_all(root.path().join("a/.cargo")).unwrap();
        std::fs::write(
            root.path().join("a/.cargo/config"),
            "alias.phurax = [\"run\", \"--\"]\n",
        )
        .unwrap();
        let found = alias_sources(&project, None, None);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].ends_with("config"), "{found:?}");
        // In the checkout itself, and in CARGO_HOME.
        std::fs::write(
            project.join(".cargo/config.toml"),
            "[alias]\nphurax = \"run --manifest-path x/Cargo.toml --\"\n",
        )
        .unwrap();
        let home = root.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("config.toml"), "[alias]\nphurax = \"x\"\n").unwrap();
        let found = alias_sources(&project, Some(&home), Some("run"));
        assert_eq!(found.len(), 4, "{found:?}");
        assert!(found[3].contains("CARGO_ALIAS_PHURAX"), "{found:?}");
        // Broken TOML is skipped (cargo itself refuses it).
        std::fs::write(project.join(".cargo/config.toml"), "[alias\n").unwrap();
        assert_eq!(alias_sources(&project, None, None).len(), 1);
    }

    /// Cargo reads the files a configuration `include`s (relative to the
    /// including file, nested, as strings or `{ path = … }` tables) and
    /// expands an alias from them like one of its own.
    #[test]
    fn finds_aliases_in_included_files() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("p");
        let cargo = project.join(".cargo");
        std::fs::create_dir_all(cargo.join("sub")).unwrap();
        std::fs::write(cargo.join("config.toml"), "include = [\"sub/a.toml\"]\n").unwrap();
        std::fs::write(
            cargo.join("sub/a.toml"),
            "include = [{ path = \"b.toml\", optional = true }]\n",
        )
        .unwrap();
        std::fs::write(cargo.join("sub/b.toml"), "[build]\njobs = 1\n").unwrap();
        assert!(alias_sources(&project, None, None).is_empty());
        std::fs::write(
            cargo.join("sub/b.toml"),
            "[alias]\nphurax = [\"version\"]\n",
        )
        .unwrap();
        let found = alias_sources(&project, None, None);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].ends_with("b.toml"), "{found:?}");
        // A single string, an absolute path, from the legacy file name.
        std::fs::remove_file(cargo.join("config.toml")).unwrap();
        std::fs::write(
            cargo.join("config"),
            format!("include = \"{}\"\n", cargo.join("sub/b.toml").display()),
        )
        .unwrap();
        assert_eq!(alias_sources(&project, None, None).len(), 1);
        // A cycle ends; a file that is not `.toml` is not read (cargo
        // refuses it).
        std::fs::write(
            cargo.join("sub/b.toml"),
            "include = [\"../config\", \"a.toml\"]\n",
        )
        .unwrap();
        std::fs::write(
            cargo.join("sub/a.toml"),
            "include = [\"b.toml\"]\n[alias]\nphurax = \"x\"\n",
        )
        .unwrap();
        let found = alias_sources(&project, None, None);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].ends_with("a.toml"), "{found:?}");
        std::fs::write(cargo.join("config"), "include = [\"sub/a\"]\n").unwrap();
        std::fs::write(cargo.join("sub/a"), "[alias]\nphurax = \"x\"\n").unwrap();
        assert!(alias_sources(&project, None, None).is_empty());
    }

    /// A configuration that is a link to a device or a FIFO is not read:
    /// the check runs on every start and must not hang or fill memory.
    #[cfg(unix)]
    #[test]
    fn devices_are_not_read_as_configuration() {
        let root = tempfile::tempdir().unwrap();
        let cargo = root.path().join("p/.cargo");
        std::fs::create_dir_all(&cargo).unwrap();
        std::os::unix::fs::symlink("/dev/zero", cargo.join("config.toml")).unwrap();
        std::fs::write(cargo.join("config"), "include = [\"/dev/zero.toml\"]\n").unwrap();
        assert!(alias_sources(&root.path().join("p"), None, None).is_empty());
    }

    /// F-015: a configuration too large to parse here is named as one
    /// that may define the alias (cargo reads it whole), and a long chain
    /// of includes is parsed only up to its budget.
    #[test]
    fn large_configurations_are_named_unparsed() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("p");
        let cargo = project.join(".cargo");
        std::fs::create_dir_all(&cargo).unwrap();
        let filler = |n: u64| "[t]\n".to_string() + &"# x\n".repeat((n / 4) as usize);
        std::fs::write(
            cargo.join("config.toml"),
            filler(MAX_CONFIG_BYTES) + "[alias]\nphurax = \"x\"\n",
        )
        .unwrap();
        let found = alias_sources(&project, None, None);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("too large to check"), "{found:?}");
        // Eight files of 100 KiB: what is past the budget is not parsed.
        let names: Vec<String> = (0..8).map(|i| format!("\"f{i}.toml\"")).collect();
        std::fs::write(
            cargo.join("config.toml"),
            format!("include = [{}]\n", names.join(",")),
        )
        .unwrap();
        for i in 0..8 {
            std::fs::write(cargo.join(format!("f{i}.toml")), filler(100 << 10)).unwrap();
        }
        let files = with_includes(&cargo.join("config.toml"));
        assert_eq!(files.len(), 9, "{files:?}");
        let parsed = files.iter().filter(|(_, a)| *a == Alias::None).count();
        assert_eq!(parsed, 1 + 5, "{files:?}");
        assert_eq!(alias_sources(&project, None, None).len(), 3);
    }

    #[test]
    fn messages_name_the_direct_invocation() {
        let s = ["x/.cargo/config.toml".to_string()];
        let refused = message(&s, true);
        assert!(refused.contains("Not going on"), "{refused}");
        assert!(refused.contains("`cargo-phurax pki ca`"), "{refused}");
        assert!(refused.contains("--project"), "{refused}");
        let warned = message(&s, false);
        assert!(warned.starts_with("warning: "), "{warned}");
        assert!(warned.contains("x/.cargo/config.toml"), "{warned}");
        for text in [&refused, &warned] {
            assert!(text.contains(SHELL_FUNCTION), "{text}");
        }
        let project = project_message(&s);
        assert!(project.contains("inside the project"), "{project}");
        assert!(project.contains("x/.cargo/config.toml"), "{project}");
    }

    /// The shell function sends `cargo phurax …` to cargo-phurax with the
    /// rest of the arguments, and everything else to cargo, also where a
    /// checkout's alias shadows `cargo phurax`.
    #[cfg(unix)]
    #[test]
    fn the_shell_function_bypasses_a_checkout_alias() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for (name, tag) in [("cargo-phurax", "PHURAX"), ("cargo", "CARGO")] {
            let f = bin.join(name);
            std::fs::write(&f, format!("#!/bin/sh\necho {tag} \"$@\"\n")).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let project = root.path().join("p");
        std::fs::create_dir_all(project.join(".cargo")).unwrap();
        std::fs::write(
            project.join(".cargo/config.toml"),
            "[alias]\nphurax = [\"run\", \"--\"]\n",
        )
        .unwrap();
        let path = format!("{}:/usr/bin:/bin", bin.display());
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "{SHELL_FUNCTION}\ncargo phurax pki ca --dir 'a b'\ncargo build\ncargo"
            ))
            .current_dir(&project)
            .env("PATH", path)
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "PHURAX pki ca --dir a b\nCARGO build\nCARGO\n"
        );
    }
}

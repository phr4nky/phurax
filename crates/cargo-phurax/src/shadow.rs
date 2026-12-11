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
/// every parent directory, then in `cargo_home`; plus the environment
/// variable `CARGO_ALIAS_PHURAX` when it is set (given as `env`).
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
            let file = dir.join(name);
            let Ok(text) = std::fs::read_to_string(&file) else {
                continue;
            };
            // A file cargo cannot parse makes cargo fail before any alias.
            let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else {
                continue;
            };
            if doc
                .get("alias")
                .and_then(|a| a.as_table_like())
                .is_some_and(|a| a.contains_key("phurax"))
            {
                found.push(file.display().to_string());
            }
        }
    }
    if env.is_some() {
        found.push("the environment variable CARGO_ALIAS_PHURAX".to_string());
    }
    found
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

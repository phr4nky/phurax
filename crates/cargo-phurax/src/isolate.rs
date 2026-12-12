//! Running cargo for a project without the project's cargo configuration.
//!
//! Cargo reads `.cargo/config.toml` (and `.cargo/config`) from the directory
//! it is started in and every parent, never from the directory of
//! `--manifest-path`; rustup picks the toolchain (`rust-toolchain.toml`) by
//! the same rule. A checkout someone else wrote can name programs there that
//! cargo then runs even for `cargo metadata`: `[build] rustc` (cargo asks it
//! for the target information), credential providers, a toolchain of its
//! own. Commands that only read the dependency graph (`sbom`, `audit`)
//! therefore start cargo from a directory outside the project and point it
//! at the manifest: the project's configuration is not read at all, so
//! nothing in it can run, whatever key it uses.
//!
//! A project that needs its own configuration to resolve dependencies
//! (registries, source replacement, `[patch]` in `.cargo/config.toml`) gets
//! a clear error and can opt back in with `--checkout-config`.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;

/// The directory of the nearest `Cargo.toml` at or above `dir`, as cargo
/// finds it without `--manifest-path`. The manifest must be a regular file,
/// not a symbolic link: cargo would read the file it points to and quote
/// its lines in the error that `sbom` and `audit` pass on.
pub fn manifest_dir(dir: &Path) -> Result<PathBuf> {
    for d in dir.ancestors() {
        if crate::fsx::checkout_file(d, "Cargo.toml")?.is_some() {
            return Ok(d.to_path_buf());
        }
    }
    anyhow::bail!(
        "could not find Cargo.toml in {} or any parent directory",
        dir.display()
    )
}

/// A directory to start cargo from in which it finds none of the project's
/// configuration: no candidate inside `project`. On Unix the file system
/// root (only root can create `/.cargo`); elsewhere the cargo home, then the
/// temporary directory.
pub fn neutral_dir(project: &Path, cargo_home: Option<&Path>) -> PathBuf {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if cfg!(unix) {
        candidates.push(PathBuf::from("/"));
    }
    candidates.extend(cargo_home.map(Path::to_path_buf));
    candidates.push(std::env::temp_dir());
    candidates
        .into_iter()
        .find(|d| d.is_absolute() && d.is_dir() && !d.starts_with(project))
        .unwrap_or_else(|| PathBuf::from(std::path::MAIN_SEPARATOR_STR))
}

/// The cargo configuration files of the project that cargo started in
/// `dir` would read (`.cargo/config.toml`, `.cargo/config` in `dir` and its
/// parents, and the files they `include`), without the user's own one in
/// `cargo_home`.
pub fn project_configs(dir: &Path, cargo_home: Option<&Path>) -> Vec<PathBuf> {
    dir.ancestors()
        .map(|d| d.join(".cargo"))
        .filter(|d| cargo_home.is_none_or(|h| d != h))
        .flat_map(|d| [d.join("config.toml"), d.join("config")])
        .filter(|f| f.is_file())
        .flat_map(|f| {
            let mut files = vec![f.clone()];
            files.extend(
                crate::shadow::with_includes(&f)
                    .into_iter()
                    .map(|(p, _)| p)
                    .filter(|p| *p != f),
            );
            files
        })
        .collect()
}

/// The user's cargo home (`$CARGO_HOME`, else `~/.cargo`).
pub fn cargo_home() -> Option<PathBuf> {
    std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")))
}

/// The cargo that started this process, else `cargo` from PATH.
pub fn cargo_program() -> std::ffi::OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into())
}

/// `cargo <args> --manifest-path <manifest_dir>/Cargo.toml`, started in a
/// directory outside the project (see the module documentation).
pub fn cargo_outside(manifest_dir: &Path, cargo_home: Option<&Path>, args: &[&str]) -> Command {
    let mut cmd = Command::new(cargo_program());
    cmd.args(args)
        .arg("--manifest-path")
        .arg(manifest_dir.join("Cargo.toml"))
        .current_dir(neutral_dir(manifest_dir, cargo_home));
    cmd
}

/// `cargo` in the project with its configuration, for `--checkout-config`:
/// `--config` on the command line still switches the rustc wrappers off.
/// What it cannot switch off: `[build] rustc`, credential providers, a
/// `rust-toolchain.toml`, and build scripts and proc macros of commands that
/// build.
pub fn cargo_in_checkout() -> Command {
    let mut cmd = Command::new(cargo_program());
    cmd.args([
        "--config",
        "build.rustc-wrapper=\"\"",
        "--config",
        "build.rustc-workspace-wrapper=\"\"",
    ]);
    cmd
}

/// The note added to a failed cargo run without the project's
/// configuration, when the project has one.
pub fn config_hint(configs: &[PathBuf]) -> String {
    if configs.is_empty() {
        return String::new();
    }
    format!(
        "\nnote: cargo ran outside the project and did not read {}: it can name programs cargo \
         runs (build.rustc, credential providers). If the project needs it to resolve its \
         dependencies (registries, source replacement, [patch]) and you trust this repository, \
         pass --checkout-config",
        configs
            .iter()
            .map(|c| c.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_never_starts_inside_the_project() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("p");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(project.join("Cargo.toml"), "[package]\n").unwrap();
        assert_eq!(manifest_dir(&project.join("src")).unwrap(), project);
        assert!(manifest_dir(root.path()).is_err());
        // A linked manifest is refused, not followed.
        #[cfg(unix)]
        {
            let other = root.path().join("q");
            std::fs::create_dir_all(&other).unwrap();
            std::os::unix::fs::symlink(project.join("Cargo.toml"), other.join("Cargo.toml"))
                .unwrap();
            let e = format!("{:#}", manifest_dir(&other).unwrap_err());
            assert!(e.contains("symbolic link"), "{e}");
        }

        // A cargo home inside the project is no way out.
        let inside = project.join(".cargo-home");
        std::fs::create_dir_all(&inside).unwrap();
        let dir = neutral_dir(&project, Some(&inside));
        assert!(!dir.starts_with(&project), "{}", dir.display());
        assert!(dir.is_absolute() && dir.is_dir(), "{}", dir.display());
        // No directory cargo searches from there is in the project.
        assert!(dir.ancestors().all(|d| !d.starts_with(&project)));

        let cmd = cargo_outside(&project, Some(&inside), &["metadata", "--locked"]);
        let cwd = cmd.get_current_dir().unwrap();
        assert!(!cwd.starts_with(&project), "{}", cwd.display());
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args[0], "metadata");
        assert_eq!(args[2], "--manifest-path");
        assert_eq!(args[3], project.join("Cargo.toml").as_os_str());
    }

    #[test]
    fn project_configs_are_named_in_the_hint() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("a/p");
        std::fs::create_dir_all(project.join(".cargo")).unwrap();
        let home = root.path().join("a/.cargo");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("config.toml"), "").unwrap();
        assert!(project_configs(&project, Some(&home)).is_empty());
        assert_eq!(config_hint(&[]), "");
        std::fs::write(project.join(".cargo/config.toml"), "[build]\n").unwrap();
        let found = project_configs(&project, Some(&home));
        assert_eq!(found, vec![project.join(".cargo/config.toml")]);
        let hint = config_hint(&found);
        assert!(hint.contains("--checkout-config"), "{hint}");
        assert!(hint.contains("config.toml"), "{hint}");
        // Files it includes are part of it.
        std::fs::write(
            project.join(".cargo/config.toml"),
            "include = [\"more.toml\"]\n",
        )
        .unwrap();
        std::fs::write(project.join(".cargo/more.toml"), "[build]\n").unwrap();
        assert_eq!(
            project_configs(&project, Some(&home)),
            vec![
                project.join(".cargo/config.toml"),
                project.join(".cargo/more.toml")
            ]
        );
    }

    /// End to end with the cargo running these tests: a `[build] rustc` in
    /// the project's configuration runs for `cargo metadata` started in the
    /// project, and does not run when cargo starts outside it.
    #[cfg(unix)]
    #[test]
    fn checkout_configuration_runs_nothing_outside() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("p");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::create_dir_all(project.join(".cargo")).unwrap();
        std::fs::write(
            project.join("Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
        )
        .unwrap();
        std::fs::write(project.join("src/main.rs"), "fn main() {}\n").unwrap();
        let marker = root.path().join("ran");
        let fake = root.path().join("fake-rustc");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\necho ran >> '{}'\nexec rustc \"$@\"\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            project.join(".cargo/config.toml"),
            format!("[build]\nrustc = \"{}\"\n", fake.display()),
        )
        .unwrap();
        let out = cargo_outside(&project, None, &["metadata", "--format-version", "1"])
            .env_remove("RUSTC")
            .env_remove("CARGO_BUILD_RUSTC")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!marker.exists(), "the project's build.rustc ran");
        // The control: started in the project, cargo runs it.
        let out = cargo_in_checkout()
            .args(["metadata", "--format-version", "1"])
            .current_dir(&project)
            .env_remove("RUSTC")
            .env_remove("CARGO_BUILD_RUSTC")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            marker.exists(),
            "control: build.rustc did not run in the project"
        );
    }
}

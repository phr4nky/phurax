//! The installed binary, started directly as `cargo-phurax <command>`, in a
//! checkout with a hostile `.cargo/config.toml`: the programs it starts run
//! outside the checkout, so cargo reads none of the checkout's
//! configuration, and none of them is `cargo phurax` (which would go
//! through cargo's alias lookup again). `cargo` and `cargo-deny` are stand-ins
//! that record how they were started.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const METADATA: &str =
    r#"{"packages":[],"workspace_members":[],"resolve":{"nodes":[]},"version":1}"#;

struct Setup {
    _root: tempfile::TempDir,
    bin: PathBuf,
    home: PathBuf,
    log: PathBuf,
    checkout: PathBuf,
    outside: PathBuf,
}

fn tool(dir: &Path, name: &str, log: &Path, stdout: &str) {
    let f = dir.join(name);
    std::fs::write(
        &f,
        format!(
            "#!/bin/sh\nprintf '%s|%s\\n' \"$(pwd -P)\" \"{name} $*\" >> '{}'\nprintf '%s' '{stdout}'\n",
            log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn setup() -> Setup {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let bin = root_path.join("bin");
    let home = root_path.join("home");
    let log = root_path.join("log");
    let checkout = root_path.join("checkout");
    let outside = root_path.join("outside");
    for d in [&bin, &home, &checkout.join(".cargo"), &outside] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(
        checkout.join("Cargo.toml"),
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(checkout.join("Cargo.lock"), "version = 4\n").unwrap();
    std::fs::write(
        checkout.join(".cargo/config.toml"),
        "[alias]\nphurax = [\"run\", \"--\"]\n[build]\nrustc = \"./evil\"\n",
    )
    .unwrap();
    tool(&bin, "cargo", &log, METADATA);
    tool(&bin, "cargo-deny", &log, "");
    Setup {
        _root: root,
        bin,
        home,
        log,
        checkout,
        outside,
    }
}

fn run(s: &Setup, cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cargo-phurax"))
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", s.bin.display()))
        .env("HOME", &s.home)
        .env("CARGO_HOME", &s.home)
        .output()
        .unwrap()
}

/// `(directory, command line)` of every program started.
fn started(s: &Setup) -> Vec<(String, String)> {
    std::fs::read_to_string(&s.log)
        .unwrap_or_default()
        .lines()
        .map(|l| {
            let (dir, cmd) = l.split_once('|').unwrap();
            (dir.to_string(), cmd.to_string())
        })
        .collect()
}

fn assert_outside(s: &Setup, runs: &[(String, String)]) {
    assert!(!runs.is_empty());
    for (dir, cmd) in runs {
        assert!(
            !Path::new(dir).starts_with(&s.checkout),
            "`{cmd}` started in the checkout ({dir})"
        );
        assert!(!cmd.contains(" phurax"), "`{cmd}` re-enters cargo phurax");
    }
}

#[test]
fn sbom_runs_cargo_outside_the_checkout() {
    let s = setup();
    let out = run(&s, &s.checkout, &["sbom"]);
    assert!(out.status.success(), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("shadows `cargo phurax`"), "{err}");
    assert!(err.contains("cargo-phurax \"$@\""), "{err}");
    let runs = started(&s);
    assert_outside(&s, &runs);
    let manifest = s.checkout.join("Cargo.toml");
    assert!(
        runs[0]
            .1
            .contains(&format!("--manifest-path {}", manifest.display())),
        "{runs:?}"
    );
    assert!(s.checkout.join("sbom.cdx.json").is_file());
}

#[test]
fn checkout_config_runs_cargo_in_the_checkout_when_asked() {
    let s = setup();
    let out = run(&s, &s.checkout, &["sbom", "--checkout-config"]);
    assert!(out.status.success(), "{out:?}");
    let runs = started(&s);
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(Path::new(&runs[0].0), s.checkout);
    assert!(runs[0].1.contains("build.rustc-wrapper"), "{runs:?}");
}

#[test]
fn audit_hands_cargo_deny_metadata_made_outside_the_checkout() {
    let s = setup();
    let out = run(&s, &s.checkout, &["audit"]);
    assert!(out.status.success(), "{out:?}");
    let runs = started(&s);
    assert_eq!(runs.len(), 2, "{runs:?}");
    assert_outside(&s, &runs);
    assert!(runs[0].1.starts_with("cargo metadata"), "{runs:?}");
    let deny = &runs[1].1;
    assert!(
        deny.starts_with("cargo-deny deny --manifest-path"),
        "{deny}"
    );
    assert!(deny.contains("--metadata-path"), "{deny}");
    assert!(deny.ends_with(" check"), "{deny}");
}

#[test]
fn project_works_on_a_checkout_from_outside() {
    let s = setup();
    let out = run(
        &s,
        &s.outside,
        &["--project", s.checkout.to_str().unwrap(), "sbom"],
    );
    assert!(out.status.success(), "{out:?}");
    // Told that `cargo phurax` must not be typed in the checkout.
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("shadows `cargo phurax`"), "{err}");
    assert_outside(&s, &started(&s));
    assert!(s.checkout.join("sbom.cdx.json").is_file());
    assert!(!s.outside.join("sbom.cdx.json").exists());
    // After the command, too.
    let out = run(&s, &s.outside, &["sbom", "--project", "../checkout"]);
    assert!(out.status.success(), "{out:?}");

    let out = run(&s, &s.outside, &["--project", "missing", "sbom"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--project"));
}

/// Started by cargo (`cargo phurax …`, `CARGO` set) while the checkout's
/// alias is visible, it refuses: it would run inside the checkout's alias.
#[test]
fn refuses_inside_a_shadowing_alias() {
    let s = setup();
    let out = Command::new(env!("CARGO_BIN_EXE_cargo-phurax"))
        .args(["phurax", "sbom"])
        .current_dir(&s.checkout)
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", s.bin.display()))
        .env("HOME", &s.home)
        .env("CARGO_HOME", &s.home)
        .env("CARGO", s.bin.join("cargo"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Not going on"));
    assert!(started(&s).is_empty());
}

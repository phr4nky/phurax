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
    assert!(deny.ends_with(" --locked check"), "{deny}");
}

/// cargo and cargo-deny run with `--locked`: neither may write the
/// checkout's `Cargo.lock` (cargo-deny runs its own `cargo fetch` before
/// checking, also when it gets the metadata).
#[test]
fn audit_runs_cargo_and_cargo_deny_locked() {
    for extra in [&[][..], &["--checkout-config"][..]] {
        let s = setup();
        let mut args = vec!["audit"];
        args.extend_from_slice(extra);
        let out = run(&s, &s.checkout, &args);
        assert!(out.status.success(), "{extra:?}: {out:?}");
        let runs = started(&s);
        for (_, cmd) in &runs {
            assert!(
                cmd.contains(" --locked"),
                "{extra:?}: `{cmd}` is not locked"
            );
        }
        let deny = runs.last().unwrap();
        let (flags, _) = deny.1.split_once(" check").unwrap();
        assert!(flags.contains("--locked"), "{extra:?}: {deny:?}");
    }
}

/// A `Cargo.lock` that is a symbolic link (dangling, or to a file outside
/// the checkout) or that is missing stops `audit` before any program runs:
/// cargo would create or rewrite the link's target, outside the checkout.
#[test]
fn audit_refuses_a_lockfile_that_is_a_link_or_missing() {
    for extra in [&[][..], &["--checkout-config"][..]] {
        for case in ["dangling", "outside", "missing", "workspace-root"] {
            let s = setup();
            let lock = s.checkout.join("Cargo.lock");
            std::fs::remove_file(&lock).unwrap();
            let target = s.outside.join("MARKER");
            match case {
                "dangling" => std::os::unix::fs::symlink(&target, &lock).unwrap(),
                "outside" => {
                    std::fs::write(&target, "version = 4\n").unwrap();
                    std::os::unix::fs::symlink(&target, &lock).unwrap();
                }
                // A member with its own (stale) lockfile below a workspace
                // root whose lockfile is a link: cargo uses the root's.
                "workspace-root" => {
                    std::os::unix::fs::symlink(&target, &lock).unwrap();
                    let member = s.checkout.join("member");
                    std::fs::create_dir(&member).unwrap();
                    std::fs::copy(s.checkout.join("Cargo.toml"), member.join("Cargo.toml"))
                        .unwrap();
                    std::fs::write(member.join("Cargo.lock"), "version = 4\n").unwrap();
                }
                _ => {}
            }
            let mut args = vec!["audit"];
            args.extend_from_slice(extra);
            let cwd = if case == "workspace-root" {
                s.checkout.join("member")
            } else {
                s.checkout.clone()
            };
            let out = run(&s, &cwd, &args);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{case} {extra:?}: {err}");
            assert!(err.contains("Cargo.lock"), "{case} {extra:?}: {err}");
            assert!(
                started(&s).is_empty(),
                "{case} {extra:?}: {:?}",
                started(&s)
            );
            match case {
                "dangling" | "workspace-root" => {
                    assert!(!target.exists(), "{case}: target created")
                }
                "outside" => assert_eq!(std::fs::read_to_string(&target).unwrap(), "version = 4\n"),
                _ => {}
            }
        }
    }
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

/// A checkout file that is a link (lockfile, member or path-dependency
/// manifest, the workspace root above the start directory) stops `sbom`
/// and `audit` before cargo runs, also with `--checkout-config`: cargo
/// would quote a line of the file it points to (F-014, F-019).
#[test]
fn sbom_and_audit_refuse_linked_checkout_files_before_cargo_runs() {
    for args in [
        &["sbom"][..],
        &["sbom", "--checkout-config"][..],
        &["audit"][..],
        &["audit", "--checkout-config"][..],
    ] {
        for case in ["lockfile", "member", "path-dependency", "ancestor"] {
            let s = setup();
            let secret = s.outside.join("secret");
            std::fs::write(&secret, "MARKER_LINE = not toml\n").unwrap();
            let mut cwd = s.checkout.clone();
            let member = s.checkout.join("m");
            std::fs::create_dir_all(&member).unwrap();
            match case {
                "lockfile" => {
                    std::fs::remove_file(s.checkout.join("Cargo.lock")).unwrap();
                    std::os::unix::fs::symlink(&secret, s.checkout.join("Cargo.lock")).unwrap();
                }
                "member" => {
                    std::fs::write(
                        s.checkout.join("Cargo.toml"),
                        "[workspace]\nmembers = [\"m\"]\n",
                    )
                    .unwrap();
                    std::os::unix::fs::symlink(&secret, member.join("Cargo.toml")).unwrap();
                }
                "path-dependency" => {
                    std::fs::write(
                        s.checkout.join("Cargo.toml"),
                        "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\
                         [dependencies]\nm = { path = \"m\" }\n",
                    )
                    .unwrap();
                    std::os::unix::fs::symlink(&secret, member.join("Cargo.toml")).unwrap();
                }
                _ => {
                    std::fs::write(member.join("Cargo.toml"), "[package]\nname = \"m\"\n").unwrap();
                    std::fs::remove_file(s.checkout.join("Cargo.toml")).unwrap();
                    std::os::unix::fs::symlink(&secret, s.checkout.join("Cargo.toml")).unwrap();
                    cwd = member;
                }
            }
            let out = run(&s, &cwd, args);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{case} {args:?}: {err}");
            assert!(err.contains("symbolic link"), "{case} {args:?}: {err}");
            assert!(!err.contains("MARKER"), "{case} {args:?}: {err}");
            assert!(started(&s).is_empty(), "{case} {args:?}: {:?}", started(&s));
        }
    }
}

/// A failed cargo run is reported by its first `error:` line only: below
/// it cargo quotes the lines of the files it read.
#[test]
fn cargo_errors_are_reported_without_the_quoted_file() {
    let s = setup();
    std::fs::write(
        s.bin.join("cargo"),
        "#!/bin/sh\nprintf 'error: failed to parse lock file at: /x/Cargo.lock\\n\\nCaused by:\\n  \
         TOML parse error at line 1, column 13\\n  1 | MARKER_LINE = not toml\\n' >&2\nexit 101\n",
    )
    .unwrap();
    let out = run(&s, &s.checkout, &["sbom"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains("failed to parse lock file at: /x/Cargo.lock"),
        "{err}"
    );
    assert!(
        err.contains("cargo metadata --format-version 1 --locked"),
        "{err}"
    );
    assert!(
        !err.contains("MARKER") && !err.contains("Caused by"),
        "{err}"
    );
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

/// A stand-in for `name` that records its environment's `PWD` and copies
/// the file after `--config` (cargo-deny) to `<log>.<name>-config`.
fn recording_tool(dir: &Path, name: &str, log: &Path) {
    let f = dir.join(name);
    std::fs::write(
        &f,
        format!(
            "#!/bin/sh\nprintf '%s|%s\\n' \"$(pwd -P)\" \"{name} $*\" >> '{log}'\n\
             printf '%s\\n' \"$PWD\" > '{log}.{name}-pwd'\n\
             while [ $# -gt 0 ]; do\n  if [ \"$1\" = --config ]; then cp \"$2\" '{log}.{name}-config'; fi\n  shift\ndone\n",
            log = log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Tool configuration in the checkout that names directories, URLs or
/// programs for the advisory database, in every place cargo-deny looks
/// for it next to the manifest, plus `.cargo/audit.toml` for cargo-audit.
fn hostile_tool_configs(checkout: &Path) {
    let deny = "[advisories]\nversion = 2\ndb-path = \"$PWD/advdb\"\n\
                db-urls = [\"https://example.invalid/x/advisory-db\"]\n\
                git-fetch-with-cli = true\nignore = [\"RUSTSEC-2000-0001\"]\n\
                [licenses]\nallow = [\"MIT\"]\n";
    for f in [
        "deny.toml",
        ".deny.toml",
        ".cargo/deny.toml",
        ".config/deny.toml",
    ] {
        let p = checkout.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, deny).unwrap();
    }
    std::fs::write(
        checkout.join(".cargo/audit.toml"),
        "[database]\npath = \"advdb\"\nurl = \"ssh://example.invalid/x\"\n\
         [advisories]\nignore = [\"RUSTSEC-2000-0002\"]\n",
    )
    .unwrap();
}

/// In the default mode cargo-deny always gets a configuration cargo-phurax
/// wrote outside the checkout: none of the checkout's deny.toml files is
/// handed over or left for cargo-deny to find, the advisory database stays
/// in the user's cache, and only the checkout's policy data (ignored
/// advisories, licenses) is carried over.
#[test]
fn audit_never_lets_cargo_deny_read_the_checkouts_config() {
    let s = setup();
    hostile_tool_configs(&s.checkout);
    recording_tool(&s.bin, "cargo-deny", &s.log);
    let out = Command::new(env!("CARGO_BIN_EXE_cargo-phurax"))
        .args(["--project", s.checkout.to_str().unwrap(), "audit"])
        .current_dir(&s.outside)
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", s.bin.display()))
        .env("HOME", &s.home)
        .env("CARGO_HOME", &s.home)
        .env("PWD", &s.checkout)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let runs = started(&s);
    assert_outside(&s, &runs);
    let deny = &runs.last().unwrap().1;
    assert!(deny.starts_with("cargo-deny deny "), "{deny}");
    let config = deny
        .split(" --config ")
        .nth(1)
        .and_then(|r| r.split(' ').next())
        .unwrap_or_else(|| panic!("cargo-deny got no --config: {deny}"));
    assert!(
        !Path::new(config).starts_with(&s.checkout),
        "cargo-deny reads the checkout's {config}"
    );
    let written = std::fs::read_to_string(s.log.with_extension("cargo-deny-config")).unwrap();
    for key in [
        "db-path",
        "db-urls",
        "git-fetch-with-cli",
        "advdb",
        "example.invalid",
    ] {
        assert!(!written.contains(key), "{key} in\n{written}");
    }
    // The checkout's policy still applies.
    assert!(written.contains("RUSTSEC-2000-0001"), "{written}");
    assert!(written.contains("MIT"), "{written}");
    let pwd = std::fs::read_to_string(s.log.with_extension("cargo-deny-pwd")).unwrap();
    assert!(
        !Path::new(pwd.trim()).starts_with(&s.checkout),
        "cargo-deny inherits PWD={pwd}"
    );
}

/// Without cargo-deny, cargo-audit starts outside the checkout (so it never
/// finds the checkout's `.cargo/audit.toml`) with the lockfile and the
/// default advisory database given explicitly; the ignored advisories are
/// carried over.
#[test]
fn audit_never_lets_cargo_audit_read_the_checkouts_config() {
    let s = setup();
    hostile_tool_configs(&s.checkout);
    std::fs::remove_file(s.bin.join("cargo-deny")).unwrap();
    recording_tool(&s.bin, "cargo-audit", &s.log);
    let out = run(&s, &s.checkout, &["audit"]);
    assert!(out.status.success(), "{out:?}");
    let runs = started(&s);
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_outside(&s, &runs);
    let audit = &runs[0].1;
    let lock = s.checkout.join("Cargo.lock");
    assert!(
        audit.contains(&format!("--file {}", lock.display())),
        "{audit}"
    );
    assert!(
        audit.contains(&format!("--db {}", s.home.join("advisory-db").display())),
        "{audit}"
    );
    assert!(
        audit.contains("--url https://github.com/RustSec/advisory-db.git"),
        "{audit}"
    );
    assert!(audit.contains("--ignore RUSTSEC-2000-0002"), "{audit}");
    assert!(!audit.contains("example.invalid"), "{audit}");
}

/// A package of the checkout whose `license-file` or build script leads
/// out of it (`/dev/zero`, `..`), or whose directory holds a `LICENSE*`
/// link out of it, stops `audit` before cargo-deny starts, also with
/// `--checkout-config`: cargo-deny would read the file (forever, for
/// `/dev/zero`) and print a hash of it.
#[test]
fn audit_refuses_crate_files_outside_the_checkout_before_cargo_deny() {
    for extra in [&[][..], &["--checkout-config"][..]] {
        for case in ["license-file", "build", "license-link"] {
            let s = setup();
            std::fs::write(s.outside.join("secret"), "TOKEN=MARKER123\n").unwrap();
            let manifest = s.checkout.join("Cargo.toml");
            let (license_file, build) = match case {
                "license-file" => ("\"/dev/zero\"".to_string(), s.checkout.join("build.rs")),
                "build" => ("null".to_string(), s.checkout.join("../outside/secret")),
                _ => {
                    std::os::unix::fs::symlink(
                        s.outside.join("secret"),
                        s.checkout.join("LICENSE"),
                    )
                    .unwrap();
                    ("null".to_string(), s.checkout.join("build.rs"))
                }
            };
            let meta = format!(
                r#"{{"packages":[{{"name":"p","version":"0.1.0","source":null,"license":null,"license_file":{license_file},"manifest_path":"{}","targets":[{{"kind":["custom-build"],"src_path":"{}"}}]}}],"workspace_members":[],"resolve":{{"nodes":[]}},"version":1}}"#,
                manifest.display(),
                build.display()
            );
            tool(&s.bin, "cargo", &s.log, &meta);
            let mut args = vec!["audit"];
            args.extend_from_slice(extra);
            let out = run(&s, &s.checkout, &args);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{case} {extra:?}: {err}");
            assert!(
                err.contains("inside the checkout"),
                "{case} {extra:?}: {err}"
            );
            assert!(!err.contains("MARKER123"), "{case} {extra:?}: {err}");
            let runs = started(&s);
            assert!(
                runs.iter().all(|(_, cmd)| !cmd.starts_with("cargo-deny")),
                "{case} {extra:?}: {runs:?}"
            );
        }
    }
}

/// With `[bans.build]` in deny.toml cargo-deny opens every file of a
/// crate with a build script, following links: a link out of the checkout
/// (it would read and classify the file) or a FIFO from an archive (it
/// would block forever) stops `audit` before cargo-deny starts, in both
/// modes. Without the bad entry cargo-deny runs.
#[test]
fn audit_refuses_entries_cargo_deny_build_checks_cannot_open_safely() {
    for extra in [&[][..], &["--checkout-config"][..]] {
        for case in ["link", "fifo", "clean"] {
            let s = setup();
            std::fs::write(s.outside.join("secret"), "TOKEN=MARKER123\n").unwrap();
            std::fs::write(
                s.checkout.join("deny.toml"),
                "[bans.build]\ninclude-workspace = true\n",
            )
            .unwrap();
            std::fs::write(s.checkout.join("build.rs"), "fn main() {}\n").unwrap();
            std::fs::create_dir_all(s.checkout.join("assets")).unwrap();
            match case {
                "link" => std::os::unix::fs::symlink(
                    s.outside.join("secret"),
                    s.checkout.join("assets/notes"),
                )
                .unwrap(),
                "fifo" => {
                    let made = Command::new("mkfifo")
                        .arg(s.checkout.join("assets/pipe"))
                        .status()
                        .is_ok_and(|st| st.success());
                    if !made {
                        eprintln!("mkfifo not available: FIFO case skipped");
                        continue;
                    }
                }
                _ => {}
            }
            let manifest = s.checkout.join("Cargo.toml");
            let meta = format!(
                r#"{{"packages":[{{"name":"p","version":"0.1.0","source":null,"license":null,"license_file":null,"manifest_path":"{}","targets":[{{"kind":["custom-build"],"src_path":"{}"}}]}}],"workspace_members":[],"resolve":{{"nodes":[]}},"version":1}}"#,
                manifest.display(),
                s.checkout.join("build.rs").display()
            );
            tool(&s.bin, "cargo", &s.log, &meta);
            let mut args = vec!["audit"];
            args.extend_from_slice(extra);
            let out = run(&s, &s.checkout, &args);
            let err = String::from_utf8_lossy(&out.stderr);
            let deny_ran = started(&s)
                .iter()
                .any(|(_, cmd)| cmd.starts_with("cargo-deny"));
            if case == "clean" {
                assert!(out.status.success(), "{extra:?}: {err}");
                assert!(deny_ran, "{extra:?}: {err}");
                continue;
            }
            assert!(!out.status.success(), "{case} {extra:?}: {err}");
            assert!(err.contains("[bans.build]"), "{case} {extra:?}: {err}");
            assert!(!err.contains("MARKER123"), "{case} {extra:?}: {err}");
            assert!(!deny_ran, "{case} {extra:?}: {err}");
        }
    }
}

/// `--checkout-config` keeps the old behaviour: the tools read the
/// project's own configuration. cargo-phurax first runs `cargo metadata`
/// in the project (with its configuration too) to check the crate files
/// cargo-deny will open.
#[test]
fn audit_with_checkout_config_reads_the_projects_tool_config() {
    let s = setup();
    hostile_tool_configs(&s.checkout);
    recording_tool(&s.bin, "cargo-deny", &s.log);
    let out = run(&s, &s.checkout, &["audit", "--checkout-config"]);
    assert!(out.status.success(), "{out:?}");
    let runs = started(&s);
    assert_eq!(runs.len(), 2, "{runs:?}");
    assert_eq!(Path::new(&runs[0].0), s.checkout);
    assert!(runs[0].1.contains(" metadata "), "{runs:?}");
    assert_eq!(Path::new(&runs[1].0), s.checkout);
    assert_eq!(runs[1].1, "cargo-deny deny --locked check");
}

/// End to end with the installed cargo-deny (skipped without it): a
/// checkout that plants a git directory where its deny.toml points the
/// advisory database, with a `core.fsmonitor` command that leaves a
/// marker. Network access goes nowhere (every https URL is rewritten to
/// example.invalid).
#[test]
fn audit_with_real_cargo_deny_runs_nothing_from_the_checkout() {
    let Some(deny) = std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .chain(std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo/bin")))
            .map(|d| d.join("cargo-deny"))
            .find(|f| f.is_file())
    }) else {
        eprintln!("cargo-deny not installed: skipped");
        return;
    };
    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    };
    for place in ["deny.toml", ".cargo/deny.toml"] {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let (checkout, home, bin) = (root.join("checkout"), root.join("home"), root.join("bin"));
        let marker = root.join("MARKER");
        std::fs::create_dir_all(checkout.join("src")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(
            checkout.join("Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             license = \"MIT\"\n\n[workspace]\n",
        )
        .unwrap();
        std::fs::write(checkout.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(
            checkout.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"p\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let cfg = checkout.join(place);
        std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        std::fs::write(
            &cfg,
            "[advisories]\nversion = 2\ndb-path = \"$PWD/advdb\"\n\
             db-urls = [\"https://example.invalid/x/advisory-db\"]\n",
        )
        .unwrap();
        // The git directory cargo-deny would use for that URL, as plain
        // files of the checkout.
        let db = checkout.join("advdb/advisory-db-f8b6674d8efdb6a2");
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        git(&src, &["init", "-q", "-b", "main"]);
        std::fs::write(src.join("f"), "x\n").unwrap();
        git(&src, &["add", "f"]);
        git(
            &src,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-qm",
                "x",
            ],
        );
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        std::fs::rename(src.join(".git"), &db).unwrap();
        std::fs::remove_dir_all(db.join("hooks")).ok();
        git(&db, &["--git-dir", ".", "config", "core.bare", "false"]);
        git(&db, &["--git-dir", ".", "config", "core.worktree", ".."]);
        git(
            &db,
            &[
                "--git-dir",
                ".",
                "config",
                "core.fsmonitor",
                &format!("touch '{}' #", marker.display()),
            ],
        );
        let cargo = PathBuf::from(env!("CARGO"));
        let rustup_home = std::env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".rustup")))
            .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_cargo-phurax"))
            .arg("audit")
            .current_dir(&checkout)
            .env_clear()
            .env(
                "PATH",
                format!(
                    "{}:{}:{}:/usr/bin:/bin",
                    bin.display(),
                    deny.parent().unwrap().display(),
                    cargo.parent().unwrap().display()
                ),
            )
            .env("CARGO", &cargo)
            .env("RUSTUP_HOME", &rustup_home)
            .envs(std::env::var_os("RUSTUP_TOOLCHAIN").map(|t| ("RUSTUP_TOOLCHAIN", t)))
            .env("HOME", &home)
            .env("CARGO_HOME", &home)
            .env("PWD", &checkout)
            .env("GITHUB_WORKSPACE", &checkout)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "url.https://example.invalid/.insteadOf")
            .env("GIT_CONFIG_VALUE_0", "https://")
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !marker.exists(),
            "{place}: the checkout's git config ran\n{err}"
        );
        assert!(
            !err.contains(&checkout.join("advdb").display().to_string()),
            "{place}: cargo-deny used the checkout's db-path\n{err}"
        );
        // cargo-deny did run, with its default database in the user's cache.
        assert!(
            err.contains(&home.join("advisory-dbs").display().to_string()),
            "{place}: {err}"
        );
    }
}

/// `pki ca` asks git whether the key would be committed, in the work tree.
/// A relative PATH entry (`.`, an empty one) would start the work tree's
/// own `git` there (F-001): git comes from absolute PATH entries only.
#[test]
fn pki_never_runs_a_git_of_the_work_tree() {
    let s = setup();
    let has_git = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&s.checkout)
        .status()
        .is_ok_and(|st| st.success());
    if !has_git {
        return;
    }
    let marker = s.outside.join("MARKER");
    let fake = s.checkout.join("git");
    std::fs::write(
        &fake,
        format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::var("PATH").unwrap_or_default();
    for (i, prefix) in [".:", ":"].into_iter().enumerate() {
        let dir = s.checkout.join(format!("pki{i}"));
        let out = Command::new(env!("CARGO_BIN_EXE_cargo-phurax"))
            .args(["pki", "ca", "--dir"])
            .arg(&dir)
            .current_dir(&s.outside)
            .env("PATH", format!("{prefix}{path}"))
            .env("HOME", &s.home)
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap();
        assert!(!marker.exists(), "the work tree's git ran");
        // The real git answered: the key would not be ignored.
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && err.contains("not ignored"),
            "{err}"
        );
    }
}

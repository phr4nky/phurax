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

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};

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

/// At most this many manifests are checked (workspace members and path
/// dependencies): the checkout decides how many there are.
const MAX_MANIFESTS: usize = 10_000;

/// The dependency tables of a manifest (also below `[target.<cfg>]`).
const DEPENDENCY_TABLES: [&str; 5] = [
    "dependencies",
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
];

/// The file `path`, if it exists: it must be a regular file, not a symbolic
/// link (also not a dangling one) or anything else.
fn regular_file(path: &Path) -> Result<Option<PathBuf>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => anyhow::bail!(
            "{} is a symbolic link: cargo would read the file it points to (anywhere on this \
             machine) and quote its lines in its errors; replace it with the file itself",
            crate::term::safe(&path.display().to_string())
        ),
        Ok(m) if !m.is_file() => anyhow::bail!(
            "{} is not a file",
            crate::term::safe(&path.display().to_string())
        ),
        Ok(_) => Ok(Some(path.to_path_buf())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| {
            format!(
                "cannot read {}",
                crate::term::safe(&path.display().to_string())
            )
        }),
    }
}

/// `base` (a real directory: no component is a symbolic link) joined with
/// `rel` as cargo joins it, one component at a time: none that `rel` adds
/// may be a symbolic link. `..` goes up from the real directory, as cargo's
/// lexical normalization does.
fn resolve(base: &Path, rel: &str) -> Result<PathBuf> {
    let mut path = base.to_path_buf();
    for c in Path::new(rel).components() {
        match c {
            std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                path.push(c.as_os_str());
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                path.pop();
            }
            std::path::Component::Normal(n) => {
                path.push(n);
                if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
                    anyhow::bail!(
                        "{} is a symbolic link: cargo would read the manifests below the \
                         directory it points to (anywhere on this machine) and quote their lines \
                         in its errors; replace it with the directory itself",
                        crate::term::safe(&path.display().to_string())
                    );
                }
            }
        }
    }
    Ok(path)
}

/// A checkout manifest, parsed (a regular file of at most
/// [`crate::fsx::MAX_READ`] bytes); errors name the position, never quote
/// the text.
fn read_manifest(path: &Path) -> Result<toml_edit::DocumentMut> {
    let text = crate::fsx::read_checkout(path)?;
    crate::parse_checkout_toml(path, &text)
}

/// The `path` of every dependency in `doc` that has one, with the directory
/// it is relative to: the manifest's own (`dir`), or the workspace root's
/// (`root`) for `[workspace.dependencies]`, `[patch]` and `[replace]`.
fn path_dependencies(
    doc: &toml_edit::DocumentMut,
    dir: &Path,
    root: &Path,
) -> Vec<(PathBuf, String)> {
    fn paths_in(table: Option<&toml_edit::Item>) -> Vec<String> {
        table
            .and_then(toml_edit::Item::as_table_like)
            .into_iter()
            .flat_map(|t| t.iter())
            .filter_map(|(_, dep)| dep.get("path")?.as_str().map(str::to_string))
            .collect()
    }
    let mut found = Vec::new();
    let mut own = |t: &toml_edit::Item| {
        for name in DEPENDENCY_TABLES {
            found.extend(
                paths_in(t.get(name))
                    .into_iter()
                    .map(|p| (dir.to_path_buf(), p)),
            );
        }
    };
    own(doc.as_item());
    for (_, target) in doc
        .get("target")
        .and_then(toml_edit::Item::as_table_like)
        .into_iter()
        .flat_map(|t| t.iter())
    {
        own(target);
    }
    let mut at_root = |t: Option<&toml_edit::Item>| {
        found.extend(paths_in(t).into_iter().map(|p| (root.to_path_buf(), p)));
    };
    at_root(doc.get("workspace").and_then(|w| w.get("dependencies")));
    at_root(doc.get("replace"));
    for (_, source) in doc
        .get("patch")
        .and_then(toml_edit::Item::as_table_like)
        .into_iter()
        .flat_map(|t| t.iter())
    {
        at_root(Some(source));
    }
    found
}

/// The member directories `pattern` (glob syntax of cargo's `glob` crate)
/// names, joined to `root` as cargo joins it (`Path::join`): an absolute
/// pattern (on Windows also one with a drive prefix) replaces the root, `..`
/// goes up. A wildcard segment is matched against the directory entries;
/// one the CLI cannot read matches all of them, so no directory cargo would
/// take is skipped. A symbolic link to a directory among the matches is
/// refused, and so is listing a directory for which `inside` fails.
fn member_dirs(
    root: &Path,
    pattern: &str,
    inside: &dyn Fn(&Path) -> Result<()>,
) -> Result<Vec<PathBuf>> {
    let mut dirs = vec![root.to_path_buf()];
    for component in Path::new(pattern).components() {
        // A part of a `&str`: the root (and a drive prefix) and `..` are
        // joined by `resolve`, as is a segment without wildcards.
        let segment = component.as_os_str().to_str().unwrap_or_default();
        if !matches!(component, std::path::Component::Normal(_))
            || !crate::glob::is_pattern(segment)
        {
            dirs = dirs
                .iter()
                .map(|d| resolve(d, segment))
                .collect::<Result<_>>()?;
            continue;
        }
        let deep = segment == "**";
        let items = crate::glob::compile(segment, crate::glob::Dialect::Cargo);
        let mut next = Vec::new();
        let mut todo: Vec<PathBuf> = std::mem::take(&mut dirs);
        // No directory outside the checkout is listed, let alone walked.
        for d in &todo {
            inside(d)?;
        }
        if deep {
            next.extend(todo.iter().cloned());
        }
        while let Some(d) = todo.pop() {
            for entry in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !deep
                    && items
                        .as_ref()
                        .is_some_and(|i| !crate::glob::matches(i, &name))
                {
                    continue;
                }
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                let path = entry.path();
                if kind.is_symlink() {
                    if std::fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
                        resolve(&d, &name)?;
                    }
                    continue;
                }
                if kind.is_dir() {
                    if deep {
                        todo.push(path.clone());
                    }
                    next.push(path);
                }
                if next.len() > MAX_MANIFESTS {
                    anyhow::bail!(
                        "the workspace members `{}` name more than {MAX_MANIFESTS} directories",
                        crate::term::safe(pattern)
                    );
                }
            }
        }
        dirs = next;
    }
    Ok(dirs)
}

/// The strings in the array `key` of the `[workspace]` table `ws`.
fn workspace_list(ws: &toml_edit::Item, key: &str) -> Vec<String> {
    ws.get(key)
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

/// `path` with `.` and `..` taken out lexically.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            _ => out.push(c.as_os_str()),
        }
    }
    out
}

/// Whether cargo leaves the package `manifest` out of the workspace whose
/// `[workspace]` table in `root` is `ws`: it lies below an `exclude` entry
/// and below no `members` entry, both joined to `root` as written (cargo
/// compares the paths without expanding wildcards; an explicit member is
/// never excluded). Where cargo's comparison and the CLI's could differ
/// (an `exclude` entry with `..`), the package counts as not excluded, so
/// it is checked.
fn is_excluded(root: &Path, ws: &toml_edit::Item, manifest: &Path) -> bool {
    let excluded = workspace_list(ws, "exclude").iter().any(|e| {
        !Path::new(e)
            .components()
            .any(|c| c == std::path::Component::ParentDir)
            && manifest.starts_with(root.join(e))
    });
    let explicit = workspace_list(ws, "members").iter().any(|m| {
        let joined = root.join(m);
        manifest.starts_with(&joined) || manifest.starts_with(lexical(&joined))
    });
    excluded && !explicit
}

/// The `package.workspace` of a manifest.
fn root_pointer(doc: &toml_edit::DocumentMut) -> Option<&str> {
    doc.get("package")
        .and_then(|p| p.get("workspace"))
        .and_then(|w| w.as_str())
}

/// The workspace root of the package in `dir` (manifest `doc`), found as
/// cargo finds it: `dir` itself for a `[workspace]`, the directory its
/// `package.workspace` names, else the nearest ancestor that is a workspace
/// not excluding the package or a package naming its root with
/// `package.workspace` (`dir` if there is none). Every ancestor manifest
/// cargo reads on the way must be a regular file.
fn workspace_root(dir: &Path, doc: &toml_edit::DocumentMut) -> Result<PathBuf> {
    if doc.get("workspace").is_some() {
        return Ok(dir.to_path_buf());
    }
    if let Some(rel) = root_pointer(doc) {
        return resolve(dir, rel);
    }
    let manifest = dir.join("Cargo.toml");
    for d in dir.ancestors().skip(1) {
        let Some(m) = regular_file(&d.join("Cargo.toml"))? else {
            continue;
        };
        let doc = read_manifest(&m)?;
        if let Some(ws) = doc.get("workspace") {
            if !is_excluded(d, ws, &manifest) {
                return Ok(d.to_path_buf());
            }
        } else if let Some(rel) = root_pointer(&doc) {
            return resolve(d, rel);
        }
    }
    Ok(dir.to_path_buf())
}

/// Checks the files `cargo metadata` reads for the project in `dir` (the
/// directory of its `Cargo.toml`, see [`manifest_dir`]) before cargo runs:
/// the manifests of the workspace root (also one above `dir`, which cargo
/// looks for), its members (globs included), every path dependency (and
/// theirs), and the workspace's `Cargo.lock`. Each must be a regular file
/// reached without a symbolic link, and lie inside the checkout (the git
/// work tree around `dir`, else the workspace root). cargo follows links,
/// and quotes a line of the file it read in its error when that line is no
/// valid TOML: a link committed as a member's `Cargo.toml` or as
/// `Cargo.lock` would otherwise put a line of any file the user can read
/// (`/proc/self/environ`, a credentials file) into the output of `sbom`
/// and `audit`. Returns the checkout's directory.
pub fn check_workspace(dir: &Path) -> Result<PathBuf> {
    let start = dir.join("Cargo.toml");
    regular_file(&start)?.with_context(|| {
        format!(
            "no Cargo.toml in {}",
            crate::term::safe(&dir.display().to_string())
        )
    })?;
    let start_doc = read_manifest(&start)?;
    let root = workspace_root(dir, &start_doc)?;
    regular_file(&root.join("Cargo.lock"))?;
    let tree = dir
        .ancestors()
        .find(|d| std::fs::symlink_metadata(d.join(".git")).is_ok());
    // A workspace root above the git work tree widens the checkout to it
    // only when it is one: a `[workspace]` manifest that is a regular file
    // (the developer's own workspace around the checkout). A
    // `package.workspace` in the checkout naming any other ancestor (`/`)
    // does not.
    let root_is_workspace = || -> Result<bool> {
        Ok(match regular_file(&root.join("Cargo.toml"))? {
            Some(m) => read_manifest(&m)?.get("workspace").is_some(),
            None => false,
        })
    };
    let boundary = match tree {
        Some(t) if root.starts_with(t) => t.to_path_buf(),
        _ if dir.starts_with(&root) && root_is_workspace()? => root.clone(),
        Some(t) => t.to_path_buf(),
        None => dir.to_path_buf(),
    };
    let inside = |manifest: &Path| -> Result<()> {
        if manifest.starts_with(&boundary) {
            return Ok(());
        }
        anyhow::bail!(
            "{} is outside the checkout ({}): cargo would read it for this project; cargo-phurax \
             lets cargo read only manifests inside the checkout. Move the crate into it",
            crate::term::safe(&manifest.display().to_string()),
            crate::term::safe(&boundary.display().to_string())
        )
    };
    let mut queue: Vec<PathBuf> = vec![start.clone()];
    let root_manifest = root.join("Cargo.toml");
    if root_manifest != start {
        inside(&root_manifest)?;
        if regular_file(&root_manifest)?.is_some() {
            queue.push(root_manifest.clone());
        }
    }
    if let Some(root_doc) = regular_file(&root_manifest)?
        .map(|m| read_manifest(&m))
        .transpose()?
        && let Some(ws) = root_doc.get("workspace")
    {
        for pattern in workspace_list(ws, "members") {
            for member in member_dirs(&root, &pattern, &inside)? {
                let manifest = member.join("Cargo.toml");
                if is_excluded(&root, ws, &manifest) {
                    continue;
                }
                inside(&manifest)?;
                if regular_file(&manifest)?.is_some() {
                    queue.push(manifest);
                }
            }
        }
    }
    let mut seen = BTreeSet::new();
    while let Some(manifest) = queue.pop() {
        if !seen.insert(manifest.clone()) {
            continue;
        }
        if seen.len() > MAX_MANIFESTS {
            anyhow::bail!("the workspace has more than {MAX_MANIFESTS} manifests");
        }
        let doc = read_manifest(&manifest)?;
        let dir = manifest.parent().unwrap_or(&root);
        // A path dependency outside the workspace root: cargo looks for its
        // own workspace root to tell whether it is a member, reading the
        // manifests above it and the one its `package.workspace` names.
        if !dir.starts_with(&root) {
            let other_dir = workspace_root(dir, &doc)?;
            let other = other_dir.join("Cargo.toml");
            if other != manifest {
                // An ancestor's manifest is read by any cargo run below
                // it (and was checked on the way up); one named by
                // `package.workspace` elsewhere must be in the checkout.
                if !dir.starts_with(&other_dir) {
                    inside(&other)?;
                }
                if let Some(m) = regular_file(&other)? {
                    read_manifest(&m)?;
                }
            }
        }
        for (base, rel) in path_dependencies(&doc, dir, &root) {
            let dep = resolve(&base, &rel)?.join("Cargo.toml");
            inside(&dep)?;
            if regular_file(&dep)?.is_some() {
                queue.push(dep);
            }
        }
    }
    Ok(boundary)
}

/// A package of the project itself (one without a `source` in `cargo
/// metadata`: a workspace member or path dependency) or a git dependency,
/// and the files of its manifest that cargo-deny opens.
#[derive(Debug, Default)]
struct LocalCrate {
    name: String,
    dir: PathBuf,
    /// Where its files must lead: the checkout, or for a git dependency
    /// its git checkout (with every link resolved).
    root: Option<PathBuf>,
    license_file: Option<PathBuf>,
    build_scripts: Vec<PathBuf>,
    /// A proc-macro: runs at build time like a build script.
    proc_macro: bool,
}

/// The project's own packages and its git dependencies, from `cargo
/// metadata`, and the checkout they lie in. cargo-deny reads files in
/// their directories (also of a git dependency, whose repository anyone
/// may have written (F-010)): the
/// `license-file`, every `LICENSE*` and `COPYING*` entry, the build script
/// (to hash it), and the paths `[[licenses.clarify]]` and
/// `[[bans.build.bypass]]` name. It follows links, and quotes the path
/// with a hash of the content in its output (one that never ends,
/// `/dev/zero`, it reads forever), so each must lead to a regular file of
/// the checkout.
#[derive(Debug, Default)]
pub struct LocalCrates {
    /// The checkout, with every link resolved.
    checkout: PathBuf,
    crates: Vec<LocalCrate>,
}

/// Where `path` leads with every link followed, and what is there; `None`
/// if nothing is (cargo-deny then reads nothing either).
fn target_of(path: &Path) -> Result<Option<(PathBuf, std::fs::Metadata)>> {
    let safe = || crate::term::safe(&path.display().to_string());
    match std::fs::canonicalize(path).and_then(|t| std::fs::metadata(&t).map(|m| (t, m))) {
        Ok(found) => Ok(Some(found)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", safe())),
    }
}

/// The git checkout cargo made for a git dependency in `dir` (canonical):
/// the `<cargo home>/git/checkouts/<name>/<revision>` directory above it,
/// where a workspace's crates share license files. Without one, `dir`
/// itself. The nearest such directory: one committed inside the
/// repository only narrows it.
fn git_checkout_root(dir: &Path) -> PathBuf {
    dir.ancestors()
        .find(|d| {
            d.parent().and_then(Path::parent).is_some_and(|c| {
                c.file_name().is_some_and(|n| n == "checkouts")
                    && c.parent()
                        .and_then(Path::file_name)
                        .is_some_and(|n| n == "git")
            })
        })
        .unwrap_or(dir)
        .to_path_buf()
}

impl LocalCrates {
    /// The packages without a `source` in `meta` (`cargo metadata`
    /// output), in `checkout` (see [`check_workspace`]), and those from
    /// git, each in its git checkout. Registry packages are not looked at.
    pub fn from_metadata(checkout: &Path, meta: &serde_json::Value) -> Result<Self> {
        let checkout = std::fs::canonicalize(checkout).with_context(|| {
            format!(
                "cannot read {}",
                crate::term::safe(&checkout.display().to_string())
            )
        })?;
        let mut crates = Vec::new();
        for p in meta["packages"].as_array().into_iter().flatten() {
            let git = p["source"].as_str().is_some_and(|s| s.starts_with("git+"));
            if !p["source"].is_null() && !git {
                continue;
            }
            let Some(dir) = p["manifest_path"]
                .as_str()
                .and_then(|m| Path::new(m).parent())
            else {
                continue;
            };
            // A git dependency's files lead into its own git checkout; one
            // that is not there has nothing cargo-deny could read.
            let root = if git {
                match std::fs::canonicalize(dir) {
                    Ok(d) => Some(git_checkout_root(&d)),
                    Err(_) => continue,
                }
            } else {
                None
            };
            let build_scripts = p["targets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|t| {
                    t["kind"]
                        .as_array()
                        .is_some_and(|k| k.iter().any(|k| k == "custom-build"))
                })
                .filter_map(|t| t["src_path"].as_str().map(PathBuf::from))
                .collect();
            let proc_macro = p["targets"].as_array().into_iter().flatten().any(|t| {
                t["kind"]
                    .as_array()
                    .is_some_and(|k| k.iter().any(|k| k == "proc-macro"))
            });
            crates.push(LocalCrate {
                proc_macro,
                name: p["name"].as_str().unwrap_or_default().to_string(),
                dir: dir.to_path_buf(),
                root,
                // Relative to the crate's directory; an absolute one
                // replaces it, as in cargo-deny.
                license_file: p["license_file"].as_str().map(|f| dir.join(f)),
                build_scripts,
            });
        }
        Ok(Self { checkout, crates })
    }

    /// Where the files of `c` must lead.
    fn root_of<'a>(&'a self, c: &'a LocalCrate) -> &'a Path {
        c.root.as_deref().unwrap_or(&self.checkout)
    }

    /// Whether `path` leads to a regular file below `root`, or to nothing.
    fn reads_inside(root: &Path, path: &Path) -> Result<bool> {
        Ok(match target_of(path)? {
            None => true,
            Some((target, meta)) => meta.is_file() && target.starts_with(root),
        })
    }

    /// Refuses a package whose manifest names a `license-file` or build
    /// script, or whose directory holds a `LICENSE*` or `COPYING*` entry,
    /// that leads anywhere but to a regular file of the checkout (an
    /// absolute path, `..`, a link): cargo-deny would read it, hash it and
    /// quote path and hash. Like [`check_workspace`], also with
    /// `--checkout-config`: these are files of the checkout, not its
    /// configuration.
    pub fn check(&self) -> Result<()> {
        let refuse = |c: &LocalCrate, what: &str, path: &Path| match &c.root {
            None => anyhow::anyhow!(
                "{} ({what}) does not lead to a regular file inside the checkout ({}): \
                 cargo-deny would read it and print a hash of its content. Replace it with a \
                 file in the checkout itself",
                crate::term::safe(&path.display().to_string()),
                crate::term::safe(&self.checkout.display().to_string())
            ),
            Some(root) => anyhow::anyhow!(
                "{} ({what}) of the git dependency {} does not lead to a regular file inside \
                 its git checkout ({}): cargo-deny would read it and print a hash of its \
                 content. Do not audit with this dependency",
                crate::term::safe(&path.display().to_string()),
                crate::term::safe(&c.name),
                crate::term::safe(&root.display().to_string())
            ),
        };
        for c in &self.crates {
            let root = self.root_of(c);
            if let Some(f) = &c.license_file
                && !Self::reads_inside(root, f)?
            {
                return Err(refuse(c, "package.license-file", f));
            }
            for b in &c.build_scripts {
                if !Self::reads_inside(root, b)? {
                    return Err(refuse(c, "package.build", b));
                }
            }
            // cargo-deny takes every entry whose name starts with
            // `LICENSE` or `COPYING` that is a file once links are
            // followed, and skips the others.
            let entries = std::fs::read_dir(&c.dir).with_context(|| {
                format!(
                    "cannot read {}",
                    crate::term::safe(&c.dir.display().to_string())
                )
            })?;
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if !(name.starts_with("LICENSE") || name.starts_with("COPYING")) {
                    continue;
                }
                let path = entry.path();
                if let Some((target, meta)) = target_of(&path)?
                    && meta.is_file()
                    && !target.starts_with(root)
                {
                    return Err(refuse(c, "license file", &path));
                }
            }
        }
        Ok(())
    }

    /// With `[bans.build]` in the configuration cargo-deny walks the
    /// directory of each crate that runs at build time (a build script or
    /// proc-macro; every crate with `include-dependencies`, `all`) without
    /// following links, and opens every entry that is no directory, links
    /// followed, to look for executables. Refuses an entry there that is
    /// neither a regular file nor a directory (a FIFO from an archive would
    /// block cargo-deny forever, a device could) and a link that leads out
    /// of the checkout (its git checkout for a git dependency) or to
    /// anything but a regular file or directory: cargo-deny would read the
    /// start of the file it leads to and classify it in its output. A
    /// dangling link is opened by nobody. Unreadable directories are
    /// skipped, as cargo-deny does.
    pub fn check_build_scan(&self, all: bool) -> Result<()> {
        for c in &self.crates {
            if !(all || c.proc_macro || !c.build_scripts.is_empty()) {
                continue;
            }
            let root = self.root_of(c);
            let mut dirs = vec![c.dir.clone()];
            while let Some(dir) = dirs.pop() {
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Ok(kind) = entry.file_type() else {
                        continue;
                    };
                    let ok = if kind.is_dir() {
                        dirs.push(path.clone());
                        true
                    } else if kind.is_file() {
                        true
                    } else if kind.is_symlink() {
                        match target_of(&path)? {
                            None => true,
                            Some((target, meta)) => {
                                (meta.is_file() || meta.is_dir()) && target.starts_with(root)
                            }
                        }
                    } else {
                        false
                    };
                    if !ok {
                        return Err(anyhow::anyhow!(
                            "{} in the crate {} is no regular file or directory of {}, or a link \
                             leading elsewhere: cargo-deny's [bans.build] check opens every \
                             file of the crate (a FIFO blocks it forever, a link makes it read \
                             a file outside). Remove the entry, or audit with a deny.toml \
                             without [bans.build]",
                            crate::term::safe(&path.display().to_string()),
                            crate::term::safe(&c.name),
                            crate::term::safe(&root.display().to_string())
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether the crate-relative path `rel` (one without `..`, `.` or a
    /// root, see `paths_read_inside` in main.rs) leads to a regular file
    /// of the checkout (of its git checkout for a git dependency), or to
    /// nothing, in every package named `name` (every package if the name
    /// is unknown). A package from a registry is not looked at.
    pub fn crate_file_inside(&self, name: Option<&str>, rel: &str) -> bool {
        self.crates
            .iter()
            .filter(|c| name.is_none_or(|n| n == c.name))
            .all(|c| Self::reads_inside(self.root_of(c), &c.dir.join(rel)).unwrap_or(false))
    }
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
            // Include paths come from the checkout: one line each.
            .map(|c| crate::term::safe(&c.display().to_string()))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `cargo metadata` output for one package of the project (`c`, no
    /// `source`) and one from a registry, which is not looked at.
    fn local_metadata(
        dir: &Path,
        license_file: Option<&str>,
        build: Option<&Path>,
    ) -> serde_json::Value {
        let mut targets =
            vec![serde_json::json!({"kind": ["lib"], "src_path": dir.join("src/lib.rs")})];
        if let Some(b) = build {
            targets.push(serde_json::json!({"kind": ["custom-build"], "src_path": b}));
        }
        serde_json::json!({"packages": [
            {"name": "c", "source": null, "manifest_path": dir.join("Cargo.toml"),
             "license_file": license_file, "targets": targets},
            {"name": "reg", "source": "registry+https://github.com/rust-lang/crates.io-index",
             "manifest_path": "/nonexistent/reg/Cargo.toml", "license_file": "/dev/zero",
             "targets": [{"kind": ["custom-build"], "src_path": "/dev/zero"}]}
        ]})
    }

    /// The files of the project's crates that cargo-deny opens (the
    /// `license-file`, the build script, `LICENSE*`/`COPYING*` entries,
    /// paths of clarify and bypass entries) must lead to regular files of
    /// the checkout: an absolute path, `..` out of it or a committed link
    /// would make cargo-deny read and hash a file outside (or read
    /// `/dev/zero` forever).
    #[cfg(unix)]
    #[test]
    fn crate_files_cargo_deny_reads_stay_in_the_checkout() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), "TOKEN=MARKER123\n").unwrap();
        let checkout = root.path().join("checkout");
        let c = checkout.join("crates/c");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        std::fs::create_dir_all(c.join("src")).unwrap();
        std::fs::write(checkout.join("LICENSE"), "MIT\n").unwrap();
        std::fs::write(c.join("LICENSE-MIT"), "MIT\n").unwrap();
        std::fs::write(c.join("build.rs"), "fn main() {}\n").unwrap();
        std::fs::write(c.join("README"), "x\n").unwrap();
        symlink(outside.join("secret"), c.join("lic")).unwrap();
        // A link to a file of the checkout leads inside it.
        symlink(checkout.join("LICENSE"), c.join("COPYING")).unwrap();
        let check = |lf: Option<&str>, build: Option<&Path>| {
            LocalCrates::from_metadata(&checkout, &local_metadata(&c, lf, build))
                .unwrap()
                .check()
                .map_err(|e| format!("{e:#}"))
        };
        for lf in [
            None,
            Some("LICENSE-MIT"),
            Some("../../LICENSE"),
            Some("missing"),
        ] {
            check(lf, Some(&c.join("build.rs"))).unwrap();
        }
        for (lf, build) in [
            (Some("/dev/zero"), None),
            (Some("../../../outside/secret"), None),
            (Some(outside.join("secret").to_str().unwrap()), None),
            (Some("lic"), None),
            // Inside, but no file: a directory.
            (Some("src"), None),
            (None, Some(c.join("../../../outside/secret"))),
            (None, Some(PathBuf::from("/dev/zero"))),
            (None, Some(c.join("lic"))),
        ] {
            let e = check(lf, build.as_deref()).unwrap_err();
            assert!(e.contains("inside the checkout"), "{e}");
            assert!(!e.contains("MARKER123"), "{e}");
        }
        // A LICENSE* entry linked outside: cargo-deny finds it by name.
        symlink(outside.join("secret"), c.join("LICENSE-APACHE")).unwrap();
        let e = check(None, None).unwrap_err();
        assert!(
            e.contains("LICENSE-APACHE") && e.contains("license file"),
            "{e}"
        );
        std::fs::remove_file(c.join("LICENSE-APACHE")).unwrap();
        // One linked to a device is no file to cargo-deny, which skips it.
        symlink("/dev/zero", c.join("LICENSE-ZERO")).unwrap();
        check(None, None).unwrap();

        let local = LocalCrates::from_metadata(&checkout, &local_metadata(&c, None, None)).unwrap();
        assert!(local.crate_file_inside(Some("c"), "LICENSE-MIT"));
        assert!(local.crate_file_inside(Some("c"), "missing"));
        assert!(!local.crate_file_inside(Some("c"), "lic"));
        assert!(!local.crate_file_inside(None, "lic"));
        assert!(!local.crate_file_inside(Some("c"), "src"));
        // Not a package of the project: cargo-deny reads it from the
        // registry's copy, not from the checkout.
        assert!(local.crate_file_inside(Some("reg"), "lic"));
    }

    /// A git dependency is read by cargo-deny like the project's crates
    /// (F-010): its `license-file`, `LICENSE*` entries and clarify paths
    /// must lead to regular files of its git checkout. An absolute
    /// `license-file` or a link out of it is refused, a shared license
    /// file at the root of the git checkout is not.
    #[cfg(unix)]
    #[test]
    fn git_dependency_files_cargo_deny_reads_stay_in_its_git_checkout() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), "TOKEN=MARKER123\n").unwrap();
        let checkout = root.path().join("checkout");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        let git_root = root.path().join("cargo/git/checkouts/dep-0123/abcdef0");
        let g = git_root.join("crates/g");
        std::fs::create_dir_all(&g).unwrap();
        std::fs::write(git_root.join("LICENSE"), "MIT\n").unwrap();
        std::fs::write(g.join("LICENSE-MIT"), "MIT\n").unwrap();
        symlink(outside.join("secret"), g.join("lic")).unwrap();
        let meta = |license_file: Option<&str>| {
            serde_json::json!({"packages": [
                {"name": "g", "source": "git+https://example.invalid/dep#abcdef0",
                 "manifest_path": g.join("Cargo.toml"), "license_file": license_file,
                 "targets": [{"kind": ["lib"], "src_path": g.join("src/lib.rs")}]},
                {"name": "gone", "source": "git+https://example.invalid/gone#abcdef0",
                 "manifest_path": root.path().join("nonexistent/Cargo.toml"),
                 "license_file": "/dev/zero", "targets": []},
                {"name": "reg", "source": "registry+https://github.com/rust-lang/crates.io-index",
                 "manifest_path": "/nonexistent/reg/Cargo.toml", "license_file": "/dev/zero",
                 "targets": []}
            ]})
        };
        let check = |lf: Option<&str>| {
            LocalCrates::from_metadata(&checkout, &meta(lf))
                .unwrap()
                .check()
                .map_err(|e| format!("{e:#}"))
        };
        for lf in [None, Some("LICENSE-MIT"), Some("../../LICENSE")] {
            check(lf).unwrap();
        }
        let secret = outside.join("secret");
        for lf in [
            "/dev/zero",
            secret.to_str().unwrap(),
            "../../../../../../../outside/secret",
            "lic",
        ] {
            let e = check(Some(lf)).unwrap_err();
            assert!(e.contains("git dependency g"), "{e}");
            assert!(!e.contains("MARKER123"), "{e}");
        }
        symlink(&secret, g.join("LICENSE-APACHE")).unwrap();
        let e = check(None).unwrap_err();
        assert!(e.contains("LICENSE-APACHE"), "{e}");
        std::fs::remove_file(g.join("LICENSE-APACHE")).unwrap();

        // Clarify and bypass paths: those of the git dependency are checked.
        let local = LocalCrates::from_metadata(&checkout, &meta(None)).unwrap();
        assert!(local.crate_file_inside(Some("g"), "LICENSE-MIT"));
        assert!(!local.crate_file_inside(Some("g"), "lic"));
        assert!(!local.crate_file_inside(None, "lic"));
        assert!(local.crate_file_inside(Some("reg"), "lic"));
    }

    /// `[bans.build]` makes cargo-deny walk the directory of each crate
    /// with a build script (every local crate with `include-dependencies`)
    /// and open every entry that is no directory, following links: a FIFO
    /// from an archive blocks it forever, a link out of the checkout makes
    /// it read and classify a file there. Both are refused before it runs.
    #[cfg(unix)]
    #[test]
    fn entries_cargo_deny_build_checks_open_stay_regular_and_inside() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), "TOKEN=MARKER123\n").unwrap();
        let checkout = root.path().join("checkout");
        let c = checkout.join("crates/c");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        std::fs::create_dir_all(c.join("src/deep")).unwrap();
        std::fs::write(checkout.join("README.md"), "x\n").unwrap();
        std::fs::write(c.join("build.rs"), "fn main() {}\n").unwrap();
        std::fs::write(c.join("src/lib.rs"), "\n").unwrap();
        // Links inside the checkout, to a file, a directory or nothing.
        symlink(checkout.join("README.md"), c.join("README.md")).unwrap();
        symlink(c.join("src"), c.join("src-link")).unwrap();
        symlink(c.join("missing"), c.join("dangling")).unwrap();
        let with_build = LocalCrates::from_metadata(
            &checkout,
            &local_metadata(&c, None, Some(&c.join("build.rs"))),
        )
        .unwrap();
        let without_build =
            LocalCrates::from_metadata(&checkout, &local_metadata(&c, None, None)).unwrap();
        // A normal crate passes.
        with_build.check_build_scan(false).unwrap();
        with_build.check_build_scan(true).unwrap();

        let refused = |local: &LocalCrates, all: bool| {
            local
                .check_build_scan(all)
                .map_err(|e| format!("{e:#}"))
                .unwrap_err()
        };
        symlink(outside.join("secret"), c.join("src/deep/notes")).unwrap();
        let e = refused(&with_build, false);
        assert!(e.contains("notes") && e.contains("[bans.build]"), "{e}");
        assert!(!e.contains("MARKER123"), "{e}");
        // Without a build script cargo-deny walks the crate only with
        // include-dependencies.
        without_build.check_build_scan(false).unwrap();
        refused(&without_build, true);
        std::fs::remove_file(c.join("src/deep/notes")).unwrap();
        // Links to a device, and to a directory outside.
        symlink("/dev/zero", c.join("zero")).unwrap();
        assert!(refused(&with_build, false).contains("zero"));
        std::fs::remove_file(c.join("zero")).unwrap();
        symlink(&outside, c.join("out")).unwrap();
        refused(&with_build, false);
        std::fs::remove_file(c.join("out")).unwrap();
        with_build.check_build_scan(false).unwrap();

        // A FIFO (an archive can hold one; git cannot).
        let made = std::process::Command::new("mkfifo")
            .arg(c.join("src/pipe"))
            .status()
            .is_ok_and(|s| s.success());
        if made {
            let e = refused(&with_build, false);
            assert!(e.contains("pipe"), "{e}");
            // A link to it is refused too.
            std::fs::rename(c.join("src/pipe"), checkout.join("pipe")).unwrap();
            symlink(checkout.join("pipe"), c.join("pipe-link")).unwrap();
            assert!(refused(&with_build, false).contains("pipe-link"));
        } else {
            eprintln!("mkfifo not available: FIFO case skipped");
        }
    }

    #[test]
    fn git_checkout_roots() {
        let p = Path::new("/h/.cargo/git/checkouts/dep-0123/abcdef0/crates/g");
        assert_eq!(
            git_checkout_root(p),
            Path::new("/h/.cargo/git/checkouts/dep-0123/abcdef0")
        );
        // A layout committed inside the repository only narrows it.
        let p = Path::new("/h/.cargo/git/checkouts/dep-0123/abcdef0/git/checkouts/x/y/g");
        assert_eq!(
            git_checkout_root(p),
            Path::new("/h/.cargo/git/checkouts/dep-0123/abcdef0/git/checkouts/x/y")
        );
        // Elsewhere (vendored): the crate's directory.
        assert_eq!(git_checkout_root(Path::new("/v/g")), Path::new("/v/g"));
    }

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

    /// A workspace as cargo reads it: root, glob members, an excluded
    /// directory, path dependencies (also of members, and in
    /// `[workspace.dependencies]` and `[patch]`), a lockfile.
    fn workspace(root: &Path) {
        let w = |rel: &str, text: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        std::fs::create_dir_all(root.join(".git")).unwrap();
        w(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\", \"tools/t?\"]\nexclude = [\"crates/old\"]\n\
             [workspace.dependencies]\nwd = { path = \"vendor/wd\" }\n\
             [patch.crates-io]\npd = { path = \"vendor/pd\" }\n",
        );
        w("Cargo.lock", "version = 4\n");
        w(
            "crates/a/Cargo.toml",
            "[package]\nname = \"a\"\n[dependencies]\nd = { path = \"../../vendor/d\" }\n\
             [target.'cfg(unix)'.dev-dependencies]\nu = { path = \"../../vendor/u\" }\n",
        );
        w("crates/b/Cargo.toml", "[package]\nname = \"b\"\n");
        w("crates/old/Cargo.toml", "not toml at all");
        w("tools/t1/Cargo.toml", "[package]\nname = \"t1\"\n");
        for v in ["d", "u", "wd", "pd"] {
            w(&format!("vendor/{v}/Cargo.toml"), "[package]\n");
        }
    }

    /// Every manifest and the lockfile cargo reads must be a regular file
    /// in the checkout, reached without a link: cargo would quote a line of
    /// the file a link points to (F-014, F-019).
    #[cfg(unix)]
    #[test]
    fn linked_manifests_and_lockfiles_anywhere_in_the_workspace_are_refused() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let secret = base.join("secret.txt");
        std::fs::write(&secret, "MARKER_LINE = not toml\n").unwrap();
        let fresh = |name: &str| {
            let root = base.join(name);
            workspace(&root);
            root
        };
        let root = fresh("ok");
        check_workspace(&root).unwrap();
        check_workspace(&root.join("crates/a")).unwrap();

        let refused = |root: &Path, start: &Path, what: &str| {
            let e = format!("{:#}", check_workspace(start).unwrap_err());
            assert!(!e.contains("MARKER"), "{what}: {e}");
            assert!(
                e.contains("symbolic link") || e.contains("outside the checkout"),
                "{what}: {e}"
            );
            let _ = root;
        };
        let link = |root: &Path, rel: &str| {
            let p = root.join(rel);
            std::fs::remove_file(&p).ok();
            symlink(&secret, &p).unwrap();
        };
        for rel in [
            "Cargo.lock",
            "crates/b/Cargo.toml",
            "tools/t1/Cargo.toml",
            "vendor/d/Cargo.toml",
            "vendor/u/Cargo.toml",
            "vendor/wd/Cargo.toml",
            "vendor/pd/Cargo.toml",
        ] {
            let root = fresh(&rel.replace('/', "_"));
            link(&root, rel);
            refused(&root, &root, rel);
        }
        // An excluded directory is not read by cargo, so not checked.
        let root = fresh("excluded");
        link(&root, "crates/old/Cargo.toml");
        check_workspace(&root).unwrap();
        // The workspace root above a member, started in the member.
        let root = fresh("ancestor");
        let member = root.join("crates/b");
        std::fs::rename(root.join("Cargo.toml"), base.join("root.toml")).unwrap();
        symlink(base.join("root.toml"), root.join("Cargo.toml")).unwrap();
        refused(&root, &member, "ancestor root");
        // A member directory that is a link, matched by a glob.
        let root = fresh("member-dir");
        let elsewhere = base.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        symlink(&secret, elsewhere.join("Cargo.toml")).unwrap();
        symlink(&elsewhere, root.join("crates/c")).unwrap();
        refused(&root, &root, "linked member dir");
        // A path dependency through a linked directory, or outside.
        let root = fresh("dep-dir");
        std::fs::remove_dir_all(root.join("vendor/d")).unwrap();
        symlink(&elsewhere, root.join("vendor/d")).unwrap();
        refused(&root, &root, "linked dependency dir");
        let root = fresh("outside");
        std::fs::write(
            root.join("crates/b/Cargo.toml"),
            "[package]\nname = \"b\"\n[dependencies]\nx = { path = \"../../../elsewhere\" }\n",
        )
        .unwrap();
        refused(&root, &root, "dependency outside");
        // `package.workspace` naming a linked root.
        let root = fresh("explicit");
        std::fs::write(
            root.join("tools/t1/Cargo.toml"),
            "[package]\nname = \"t1\"\nworkspace = \"../../../elsewhere\"\n",
        )
        .unwrap();
        refused(&root, &root.join("tools/t1"), "explicit root outside");
        // A broken manifest is reported by position, not quoted.
        let root = fresh("broken");
        std::fs::write(root.join("crates/b/Cargo.toml"), "MARKER_LINE = not toml\n").unwrap();
        let e = format!("{:#}", check_workspace(&root).unwrap_err());
        assert!(!e.contains("MARKER") && e.contains("line 1"), "{e}");
    }

    /// End to end with the cargo running these tests: without the check,
    /// cargo quotes the linked lockfile's line in its error.
    #[cfg(unix)]
    #[test]
    fn cargo_quotes_a_linked_lockfile_that_the_check_refuses() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let project = base.join("p");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(
            project.join("Cargo.toml"),
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
        )
        .unwrap();
        std::fs::write(project.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(base.join("secret"), "MARKER_LINE = not toml\n").unwrap();
        std::os::unix::fs::symlink(base.join("secret"), project.join("Cargo.lock")).unwrap();
        let out = cargo_outside(&project, None, &["metadata", "--format-version", "1"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("MARKER_LINE"),
            "control: cargo no longer quotes the file"
        );
        let e = format!("{:#}", check_workspace(&project).unwrap_err());
        assert!(e.contains("symbolic link") && !e.contains("MARKER"), "{e}");
    }

    /// Workspace members are joined to the root as cargo joins them: an
    /// absolute member replaces the root and `..` goes up, so a member
    /// written that way gets the same checks as one written relative to the
    /// root (F-011).
    #[cfg(unix)]
    #[test]
    fn absolute_and_parent_members_are_checked_where_cargo_reads_them() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let secret = base.join("secret.txt");
        std::fs::write(&secret, "MARKER_LINE = not toml\n").unwrap();
        let elsewhere = base.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("Cargo.toml"), "[package]\nname = \"e\"\n").unwrap();
        let with_members = |name: &str, members: &[String]| {
            let root = base.join(name);
            workspace(&root);
            let list: Vec<String> = members.iter().map(|m| format!("{m:?}")).collect();
            std::fs::write(
                root.join("Cargo.toml"),
                format!("[workspace]\nmembers = [{}]\n", list.join(", ")),
            )
            .unwrap();
            root
        };
        let refused = |start: &Path, what: &str, why: &str| {
            let e = format!("{:#}", check_workspace(start).unwrap_err());
            assert!(!e.contains("MARKER"), "{what}: {e}");
            assert!(e.contains(why), "{what}: {e}");
        };

        // The checkout's own member, by absolute path, with a linked manifest.
        let root = base.join("abs-link");
        let member = root.join("crates/b");
        let root = with_members("abs-link", &[member.display().to_string()]);
        std::fs::remove_file(member.join("Cargo.toml")).unwrap();
        symlink(&secret, member.join("Cargo.toml")).unwrap();
        refused(&root, "absolute member, linked manifest", "symbolic link");
        // The same with a glob below the absolute part.
        let root = base.join("abs-glob");
        let root = with_members("abs-glob", &[format!("{}/crates/*", root.display())]);
        std::fs::remove_file(root.join("crates/b/Cargo.toml")).unwrap();
        symlink(&secret, root.join("crates/b/Cargo.toml")).unwrap();
        refused(&root, "absolute glob, linked manifest", "symbolic link");
        // An absolute member outside the checkout.
        let root = with_members("abs-out", &[elsewhere.display().to_string()]);
        refused(&root, "absolute member outside", "outside the checkout");
        let root = with_members("abs-out-glob", &[format!("{}/*", base.display())]);
        refused(&root, "absolute glob outside", "outside the checkout");
        // `..` out of the root, also after a glob.
        let root = with_members("parent", &["../elsewhere".to_string()]);
        refused(&root, "parent member outside", "outside the checkout");
        let root = with_members("parent-glob", &["crates/*/../../../elsewhere".to_string()]);
        refused(&root, "parent after glob", "outside the checkout");
        // An absolute member inside the checkout with a real manifest is fine.
        let root = base.join("abs-ok");
        let member = root.join("crates/b");
        let root = with_members("abs-ok", &[member.display().to_string()]);
        check_workspace(&root).unwrap();
        let root = with_members("parent-ok", &["crates/a/../b".to_string()]);
        check_workspace(&root).unwrap();

        // Control, end to end: cargo reads the absolute member's linked
        // manifest and quotes its line.
        let project = base.join("e2e");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::create_dir_all(project.join("m")).unwrap();
        std::fs::write(
            project.join("Cargo.toml"),
            format!(
                "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
                 [workspace]\nmembers = [{:?}]\n",
                project.join("m").display().to_string()
            ),
        )
        .unwrap();
        std::fs::write(project.join("src/main.rs"), "fn main() {}\n").unwrap();
        symlink(&secret, project.join("m/Cargo.toml")).unwrap();
        let out = cargo_outside(&project, None, &["metadata", "--format-version", "1"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("MARKER_LINE"),
            "control: cargo no longer reads absolute members"
        );
        refused(&project, "end to end", "symbolic link");
    }

    /// The workspace root and its members as cargo finds them: `exclude`
    /// does not remove an explicit member, an excluded package belongs to
    /// the next workspace further up, and an ancestor package with
    /// `package.workspace` names the root. Each case let cargo read (and
    /// quote) a linked manifest the check never looked at.
    #[cfg(unix)]
    #[test]
    fn the_root_and_members_are_the_ones_cargo_loads() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let secret = base.join("secret.txt");
        std::fs::write(&secret, "MARKER_LINE = not toml\n").unwrap();
        let w = |p: PathBuf, text: &str| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        let linked = |p: PathBuf| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            symlink(&secret, p).unwrap();
        };
        let refused = |start: &Path, what: &str| {
            let e = format!("{:#}", check_workspace(start).unwrap_err());
            assert!(
                !e.contains("MARKER") && e.contains("symbolic link"),
                "{what}: {e}"
            );
        };
        let pkg = "[package]\nname = \"p\"\n";

        // (a) An explicit member that is also excluded, or below an exclude.
        for (name, member) in [("a", "crates/old"), ("a2", "crates/old/sub")] {
            let root = base.join(name);
            std::fs::create_dir_all(root.join(".git")).unwrap();
            w(
                root.join("Cargo.toml"),
                &format!("[workspace]\nmembers = [{member:?}]\nexclude = [\"crates/old\"]\n"),
            );
            linked(root.join(member).join("Cargo.toml"));
            refused(&root, name);
        }
        // A glob match that is excluded is not read by cargo, so not checked.
        let root = base.join("a3");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        w(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/old\"]\n",
        );
        linked(root.join("crates/old/Cargo.toml"));
        check_workspace(&root).unwrap();

        // (b) Excluded by the nearest workspace: the one above is the root.
        let root = base.join("b");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        w(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"mid/x\", \"other\"]\n",
        );
        w(
            root.join("mid/Cargo.toml"),
            "[workspace]\nmembers = []\nexclude = [\"x\"]\n",
        );
        w(root.join("mid/x/Cargo.toml"), pkg);
        linked(root.join("other/Cargo.toml"));
        refused(&root.join("mid/x"), "b");

        // (c) An ancestor package naming its workspace root.
        let root = base.join("c");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        w(
            root.join("Cargo.toml"),
            "[package]\nname = \"top\"\nworkspace = \"ptr\"\n",
        );
        w(root.join("sub/Cargo.toml"), pkg);
        linked(root.join("ptr/Cargo.toml"));
        refused(&root.join("sub"), "c");
        // ... also one outside the checkout.
        let root = base.join("c2");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        w(
            root.join("Cargo.toml"),
            "[package]\nname = \"top\"\nworkspace = \"../c2-root\"\n",
        );
        w(root.join("sub/Cargo.toml"), pkg);
        w(base.join("c2-root/Cargo.toml"), "[package]\nname = \"r\"\n");
        let e = format!("{:#}", check_workspace(&root.join("sub")).unwrap_err());
        assert!(e.contains("outside the checkout"), "c2: {e}");

        // (d) A path dependency outside the workspace root: cargo looks for
        // its workspace root and reads the manifests above it (F-018).
        let tree = base.join("d");
        std::fs::create_dir_all(tree.join(".git")).unwrap();
        w(
            tree.join("ws/Cargo.toml"),
            "[workspace]\nmembers = [\"app\"]\n",
        );
        w(
            tree.join("ws/app/Cargo.toml"),
            "[package]\nname = \"app\"\n[dependencies]\nx = { path = \"../../vendor/x\" }\n",
        );
        w(
            tree.join("vendor/x/Cargo.toml"),
            "[package]\nname = \"x\"\n",
        );
        check_workspace(&tree.join("ws")).unwrap();
        linked(tree.join("vendor/Cargo.toml"));
        refused(&tree.join("ws"), "d: ancestor of a path dependency");
        // ... and the root its `package.workspace` names.
        std::fs::remove_file(tree.join("vendor/Cargo.toml")).unwrap();
        w(
            tree.join("vendor/x/Cargo.toml"),
            "[package]\nname = \"x\"\nworkspace = \"../xr\"\n",
        );
        linked(tree.join("vendor/xr/Cargo.toml"));
        refused(
            &tree.join("ws"),
            "d: package.workspace of a path dependency",
        );
    }

    /// `package.workspace` naming an ancestor above the git work tree that
    /// is no workspace does not widen the checkout to that ancestor.
    #[cfg(unix)]
    #[test]
    fn an_explicit_root_above_the_checkout_must_be_a_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let other = base.join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("Cargo.toml"), "[package]\nname = \"o\"\n").unwrap();
        let root = base.join("co");
        workspace(&root);
        std::fs::write(
            root.join("tools/t1/Cargo.toml"),
            "[package]\nname = \"t1\"\nworkspace = \"../../..\"\n\
             [dependencies]\no = { path = \"../../../other\" }\n",
        )
        .unwrap();
        let e = format!("{:#}", check_workspace(&root.join("tools/t1")).unwrap_err());
        assert!(e.contains("outside the checkout"), "{e}");
        // The developer's own workspace around the checkout still counts.
        std::fs::write(
            base.join("Cargo.toml"),
            "[workspace]\nmembers = [\"co/tools/t1\"]\n",
        )
        .unwrap();
        check_workspace(&root.join("tools/t1")).unwrap();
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
        // A name with a line break cannot add a line of its own.
        let hint = config_hint(&[PathBuf::from("a\nerror: forged.toml")]);
        assert_eq!(hint.matches('\n').count(), 1, "{hint}");
        assert!(hint.contains("a\\u{a}error: forged.toml"), "{hint}");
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

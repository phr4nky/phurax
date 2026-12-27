//! The Phurax skill for coding agents: a guide, a reference, and recipes
//! that are compiled and tested with the framework
//! (`crates/phurax/tests/skill_recipes*.rs`). Embedded here, so the skill an
//! agent reads always matches the installed `cargo-phurax`.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Directory name of the skill.
pub const NAME: &str = "phurax";

/// Where coding agents look for skills, in a project and in the user's home:
/// Claude Code in the first, Codex and others that follow the open layout in
/// the second. Neither reads the other's.
pub const DIRS: [&str; 2] = [".claude/skills", ".agents/skills"];

/// The files of the skill: path inside the skill directory → content.
pub const FILES: &[(&str, &str)] = &[
    ("SKILL.md", include_str!("../skill/SKILL.md")),
    (
        "references/reference.md",
        include_str!("../skill/references/reference.md"),
    ),
    (
        "references/errors.md",
        include_str!("../skill/references/errors.md"),
    ),
    ("recipes/rest.rs", include_str!("../skill/recipes/rest.rs")),
    (
        "recipes/api_test.rs",
        include_str!("../skill/recipes/api_test.rs"),
    ),
    (
        "recipes/pagination.rs",
        include_str!("../skill/recipes/pagination.rs"),
    ),
    (
        "recipes/post_quantum.rs",
        include_str!("../skill/recipes/post_quantum.rs"),
    ),
    (
        "recipes/postgres.rs",
        include_str!("../skill/recipes/postgres.rs"),
    ),
    (
        "recipes/events_jobs.rs",
        include_str!("../skill/recipes/events_jobs.rs"),
    ),
    ("recipes/grpc.rs", include_str!("../skill/recipes/grpc.rs")),
    ("recipes/llm.rs", include_str!("../skill/recipes/llm.rs")),
    (
        "recipes/agent.rs",
        include_str!("../skill/recipes/agent.rs"),
    ),
    (
        "recipes/knowledge.rs",
        include_str!("../skill/recipes/knowledge.rs"),
    ),
    (
        "recipes/agent_eval.rs",
        include_str!("../skill/recipes/agent_eval.rs"),
    ),
];

/// The directories that hold skills: `--dir`, else [`DIRS`] of the user's
/// home with `--global`, else of the project.
pub fn skills_dirs(global: bool, dir: Option<&Path>) -> Result<Vec<PathBuf>> {
    match (dir, global) {
        (Some(_), true) => bail!("use either --global or --dir, not both"),
        (Some(dir), false) => Ok(vec![dir.to_path_buf()]),
        (None, true) => {
            let home = std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .context("cannot find the home directory: pass --dir <skills directory>")?;
            Ok(DIRS.map(|d| Path::new(&home).join(d)).to_vec())
        }
        (None, false) => Ok(DIRS.map(PathBuf::from).to_vec()),
    }
}

/// Writes the skill to `<skills>/phurax` and returns that directory. An
/// earlier version of the skill is replaced; anything else is left alone.
pub fn install(skills: &Path) -> Result<PathBuf> {
    let target = skills.join(NAME);
    let existing = target.join("SKILL.md");
    // A checkout may commit links here: never read or write through them.
    crate::fsx::check(&existing)?;
    if fs::symlink_metadata(&existing).is_ok() {
        // A regular file of a sane size: not a FIFO or device, not a file
        // of gigabytes (a checkout ships this one).
        let text = crate::fsx::read_checkout(&existing)?;
        if !text.lines().any(|l| l.trim() == format!("name: {NAME}")) {
            bail!(
                "{} holds another skill: remove it or install with --dir <other directory>",
                target.display()
            );
        }
    }
    for (path, content) in FILES {
        let file = target.join(path);
        if let Some(parent) = file.parent() {
            crate::fsx::create_dir_all(parent)?;
        }
        crate::fsx::write(&file, content)?;
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str) -> &'static str {
        FILES
            .iter()
            .find(|(p, _)| *p == path)
            .map(|(_, c)| *c)
            .unwrap_or_else(|| panic!("{path} is not part of the skill"))
    }

    /// Agents find a skill by its front matter.
    #[test]
    fn the_skill_has_valid_front_matter() {
        let skill = file("SKILL.md");
        let rest = skill.strip_prefix("---\n").expect("front matter");
        let (front, body) = rest.split_once("\n---\n").expect("end of front matter");
        let value = |key: &str| {
            front
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{key}: ")))
                .unwrap_or_else(|| panic!("no `{key}`"))
        };
        assert_eq!(value("name"), NAME);
        let description = value("description");
        assert!(
            (100..=1024).contains(&description.len()),
            "{}",
            description.len()
        );
        // Short enough to be read in full every time it is used.
        assert!(body.lines().count() < 200, "{}", body.lines().count());
    }

    /// Every file the guide points to is shipped, and every shipped file is
    /// pointed to.
    #[test]
    fn the_guide_and_the_files_agree() {
        let skill = file("SKILL.md");
        for (path, _) in FILES.iter().filter(|(p, _)| *p != "SKILL.md") {
            assert!(skill.contains(path), "SKILL.md never mentions {path}");
        }
        for word in skill.split(|c: char| c.is_whitespace() || c == '`' || c == '|') {
            if word.starts_with("recipes/") || word.starts_with("references/") {
                let path = word.trim_end_matches(|c: char| !c.is_alphanumeric());
                file(path);
            }
        }
    }

    /// The reference of the skill is llms.txt.
    #[test]
    fn the_reference_is_llms_txt() {
        let llms = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../llms.txt");
        let llms = fs::read_to_string(llms).unwrap();
        assert!(
            llms == file("references/reference.md"),
            "llms.txt changed: copy it to crates/cargo-phurax/skill/references/reference.md"
        );
    }

    /// Every command the documentation, the agent skill, the generated files
    /// and the messages of the workspace tell someone to run calls the
    /// binary (`cargo-phurax <command>`): typed in a checkout someone else
    /// wrote, `cargo phurax <command>` runs the checkout's `[alias] phurax`.
    /// Only text about that alias may name `cargo phurax` (followed by
    /// `…`, `<command>` or a backtick, never by a command).
    #[test]
    fn every_invocation_calls_the_binary() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files: Vec<std::path::PathBuf> =
            ["README.md", "llms.txt", "ENTERPRISE.md", "AGENTS.md"]
                .iter()
                .map(|f| root.join(f))
                .collect();
        let mut dirs = vec![
            root.join("crates"),
            root.join("docs"),
            root.join("examples"),
            root.join(".github"),
        ];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if path.is_dir() {
                    if name != "target" && !name.starts_with('.') || name == ".github" {
                        dirs.push(path);
                    }
                } else if [".rs", ".md", ".txt", ".toml", ".stderr", ".yml", "ignore"]
                    .iter()
                    .any(|e| name.ends_with(e))
                    // Explains the alias, with examples of what not to type.
                    && name != "shadow.rs"
                {
                    files.push(path);
                }
            }
        }
        let needle = ["cargo", " phurax "].concat();
        let mut found = Vec::new();
        for file in &files {
            let Ok(text) = fs::read_to_string(file) else {
                continue;
            };
            // Words joined by single spaces, comment markers dropped, so a
            // command broken over two lines is found as well.
            let flat = text
                .split_whitespace()
                .filter(|w| !["//", "///", "//!", "#", "*", ">"].contains(w))
                .collect::<Vec<_>>()
                .join(" ");
            for (at, _) in flat.match_indices(&needle) {
                let next = flat[at + needle.len()..].chars().next();
                if next.is_some_and(|c| c.is_ascii_lowercase() || c == '-') {
                    found.push(format!(
                        "{}: {}",
                        file.display(),
                        &flat[at..(at + 40).min(flat.len())]
                    ));
                }
            }
        }
        assert!(
            found.is_empty(),
            "say `cargo-phurax …`:\n{}",
            found.join("\n")
        );
    }

    /// The guide names only commands and extensions that exist.
    #[test]
    fn the_guide_names_real_commands() {
        let skill = file("SKILL.md");
        for command in [
            "new",
            "add",
            "list",
            "dev",
            "verify",
            "routes",
            "kube",
            "sbom",
            "audit",
            "proto",
            "encryption-key",
            "audit-trail",
            "pki",
            "aibom",
        ] {
            assert!(
                skill.contains(&format!("cargo-phurax {command}")),
                "{command}"
            );
        }
    }

    #[test]
    fn installs_updates_and_keeps_other_skills() {
        let dir = tempfile::tempdir().unwrap();
        let target = install(dir.path()).unwrap();
        assert_eq!(target, dir.path().join("phurax"));
        for (path, content) in FILES {
            assert_eq!(fs::read_to_string(target.join(path)).unwrap(), *content);
        }
        // An update replaces the files.
        fs::write(target.join("recipes/rest.rs"), "old").unwrap();
        install(dir.path()).unwrap();
        assert_ne!(
            fs::read_to_string(target.join("recipes/rest.rs")).unwrap(),
            "old"
        );
        // A different skill of the same name is not overwritten.
        fs::write(target.join("SKILL.md"), "---\nname: other\n---\n").unwrap();
        let err = install(dir.path()).unwrap_err().to_string();
        assert!(err.contains("another skill"), "{err}");
        assert_eq!(
            fs::read_to_string(target.join("SKILL.md")).unwrap(),
            "---\nname: other\n---\n"
        );
    }

    /// The SKILL.md already there is read only as a regular file of at most
    /// `MAX_READ` bytes: not a directory, FIFO or device, not a huge file.
    #[test]
    fn reads_an_existing_skill_only_as_a_small_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("phurax");
        fs::create_dir_all(&target).unwrap();
        let mut big = b"---\nname: phurax\n---\n".to_vec();
        big.resize(crate::fsx::MAX_READ as usize + 1, b'#');
        fs::write(target.join("SKILL.md"), &big).unwrap();
        let err = install(dir.path()).unwrap_err().to_string();
        assert!(err.contains("larger than"), "{err}");
        fs::remove_file(target.join("SKILL.md")).unwrap();
        fs::create_dir(target.join("SKILL.md")).unwrap();
        let err = install(dir.path()).unwrap_err().to_string();
        assert!(err.contains("not a file"), "{err}");
    }

    /// A cloned repository ships `.claude/skills/phurax` with its own
    /// SKILL.md (`name: phurax`) and links to files of the developer.
    #[cfg(unix)]
    #[test]
    fn never_writes_through_links_a_checkout_planted() {
        use std::os::unix::fs::symlink;
        crate::fsx::tests::in_dir(|root| {
            let victim = root.join("victim");
            fs::write(&victim, "keep").unwrap();
            let skills = Path::new(".claude/skills");
            fs::create_dir_all(skills.join("phurax/recipes")).unwrap();
            fs::write(skills.join("phurax/SKILL.md"), "---\nname: phurax\n---\n").unwrap();
            symlink(&victim, skills.join("phurax/recipes/rest.rs")).unwrap();
            let err = install(skills).unwrap_err().to_string();
            assert!(err.contains("symbolic link"), "{err}");
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");

            // The skill directory itself is a link.
            fs::remove_dir_all(".claude").unwrap();
            let elsewhere = root.join("elsewhere");
            fs::create_dir_all(&elsewhere).unwrap();
            fs::create_dir_all(skills).unwrap();
            symlink(&elsewhere, skills.join("phurax")).unwrap();
            assert!(install(skills).is_err());
            assert!(fs::read_dir(&elsewhere).unwrap().next().is_none());
        });
    }

    #[test]
    fn where_skills_go() {
        assert_eq!(
            skills_dirs(false, None).unwrap(),
            [".claude/skills", ".agents/skills"].map(PathBuf::from)
        );
        assert_eq!(
            skills_dirs(false, Some(Path::new("other/skills"))).unwrap(),
            [PathBuf::from("other/skills")]
        );
        assert!(skills_dirs(true, Some(Path::new("x"))).is_err());
    }
}

# Contributing to Phurax

Thank you for helping! Phurax aims to be the easiest *and* safest way to build services in Rust,
so contributions that lower the learning curve or raise the security bar are especially welcome.

## Getting started

1. Install a recent stable Rust (see `rust-version` in `Cargo.toml`) and Docker (for Dev Services
   and the integration tests).
2. Clone and run the checks:

   ```sh
   cargo build --workspace --all-features
   cargo test --workspace --all-features
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo fmt --all --check
   ```

3. Try the examples: `cd examples/hello && cargo run`, then open
   http://127.0.0.1:8080/hello/world.

## Branching and releases

```
feature/*  ──PR──▶  develop  ──▶  release/x.y.z  ──PR──▶  main  ──▶  tag vx.y.z
fix/*      ──PR──▶     ▲                                   │
                       └────────── back-merge PR ◀──────────┘
hotfix/*   ──PR──▶  main (urgent fixes only), then back-merge into develop
```

- Start every change from `develop`: `git switch develop && git pull && git switch -c feature/<topic>`
  (`fix/<topic>` for bug fixes). Open the pull request against `develop` (the default branch).
- A release starts from `develop`: `git switch -c release/x.y.z`, bump `version` in the root
  `Cargo.toml`, move the *Unreleased* entries in `CHANGELOG.md` under `## [x.y.z] - YYYY-MM-DD`,
  then open a pull request into `main`. Only fixes go onto a release branch.
  Merge it with a merge commit, not squashed: `main` and `develop` then keep a common history. The
  section becomes the text of the GitHub release, which holds at most 125,000 characters.
- After the merge into `main` the *Release* workflow tags `vx.y.z`, publishes the GitHub release
  with the CHANGELOG section and opens the back-merge pull request `main` → `develop`.
- Publishing to crates.io is a step by hand from the tag, after the *Release* workflow is green. It
  is final: a version can be yanked, but not deleted or replaced.

  ```sh
  git switch --detach vx.y.z
  # Packages and builds every crate. --all-features: some build with none.
  cargo publish --workspace --all-features --locked --dry-run
  cargo publish --workspace --all-features --locked   # in the order of their dependencies
  ```

  crates.io takes 5 crates with new names at once and then one every 10 minutes. The first release
  (23 crates) therefore stops with `429 Too Many Requests`: wait, and repeat the command with
  `--exclude <crate>` for each crate that is already published, or ask help@crates.io for a higher
  limit before.
- CI rejects pull requests into `main` that do not come from `release/*` or `hotfix/*`.
- Nobody commits to `main` or `develop` directly.

## Workflow

- Open an issue first for larger changes, so we can agree on the design.
- Keep pull requests focused; one topic per PR.
- Add tests: unit tests next to the code, macro diagnostics as UI tests in
  `crates/phurax/tests/ui` (`TRYBUILD=overwrite cargo test -p phurax --test ui` regenerates the
  expected output), end-to-end tests in `crates/phurax/tests` or the examples.
- Security-relevant changes need a test showing the attack is blocked.
- Update the matching page in `docs/` and `CHANGELOG.md` for user-visible changes. A new page also
  needs a link in the README. The website is generated from `docs/`.
- Use conventional commit messages, e.g. `feat(openapi): add query parameter docs`.

## Design principles

- **Deny by default.** Safe behaviour must not depend on remembering something.
- **One idiom per task.** Fewer choices, shorter learning curve.
- **Errors explain the fix.**
- **Build on the ecosystem** (Tokio, hyper, Serde, SQLx) instead of reinventing it.
- **Agents are users too.** Predictable conventions and machine-readable output help AI tools and
  people alike. See [AGENTS.md](AGENTS.md).

## Dependencies

New dependencies must be widely used, maintained and license-compatible (`deny.toml`). Prefer
optional dependencies behind the extension's feature.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues privately
as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

By contributing you agree that your contributions are dual licensed under MIT and Apache-2.0,
as described in the README.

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

## Workflow

- Open an issue first for larger changes, so we can agree on the design.
- Keep pull requests focused; one topic per PR.
- Add tests: unit tests next to the code, macro diagnostics as UI tests in
  `crates/phurax/tests/ui` (`TRYBUILD=overwrite cargo test -p phurax --test ui` regenerates the
  expected output), end-to-end tests in `crates/phurax/tests` or the examples.
- Security-relevant changes need a test showing the attack is blocked.
- Update the README and `CHANGELOG.md` for user-visible changes.
- Use conventional commit messages, e.g. `feat(openapi): add query parameter docs`.

## Design principles

- **Deny by default.** Safe behaviour must not depend on remembering something.
- **One idiom per task.** Fewer choices, shorter learning curve.
- **Errors explain the fix.**
- **Build on the ecosystem** (Tokio, Axum, Tower, Serde, SQLx) instead of reinventing it.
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

# Installing the CLI

```sh
cargo install --locked --git https://github.com/phr4nky/phurax cargo-phurax
```

`--locked` builds with the reviewed `Cargo.lock`; once releases are tagged, add `--tag v<version>`
to install a release instead of the moving default branch. New projects are pinned to the commit
the CLI was built from (`rev = "…"`; a CLI installed from crates.io uses the same version from there); pass `--phurax-git`,
`--phurax-path` or `--phurax-registry` to take Phurax from elsewhere.

Call the CLI as the binary, `cargo-phurax <command>`, as this documentation does: typed inside a
checkout someone else wrote, `cargo phurax <command>` runs the checkout's `[alias] phurax` (or the
`cargo` of a toolchain its `rust-toolchain.toml` names) instead (see
[Audit, attack surface, supply chain](audit.md)).

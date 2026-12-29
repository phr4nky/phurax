# Phurax

**The cloud-native, security-first enterprise framework for Rust that AI agents love to work with.**

Declarative REST endpoints, dependency injection, typed configuration, Dev Services and a
hot-restarting dev mode, built on Tokio, hyper, Serde and SQLx.

```sh
cargo install --locked cargo-phurax
cargo-phurax new hello
cd hello
cargo-phurax dev          # http://127.0.0.1:8080/hello/world, restarts on every change
```

```rust,ignore
use phurax::prelude::*;

#[service]
pub struct Greeter;

#[controller("/hello")]
impl Greeter {
    /// Greets a person.
    #[get("/{name}")]
    #[permit_all]
    async fn hello(&self, name: String) -> Result<String> {
        Ok(format!("Hello, {name}!"))
    }
}

#[application]
async fn main() {
    Phurax::run().await;
}
```

- **Deny by default, checked by the compiler.** An endpoint without an access rule
  [does not build](https://github.com/phr4nky/phurax/blob/main/docs/security.md).
- **Hardened authentication.** [OIDC/JWT and DPoP](https://github.com/phr4nky/phurax/blob/main/docs/authentication.md), also with
  post-quantum signatures (ML-DSA), [sessions and passkeys](https://github.com/phr4nky/phurax/blob/main/docs/sessions.md),
  [API keys](https://github.com/phr4nky/phurax/blob/main/docs/api-keys.md), [mTLS](https://github.com/phr4nky/phurax/blob/main/docs/tls.md).
- **Security reviews from the code.** A [threat model](https://github.com/phr4nky/phurax/blob/main/docs/threat-model.md), a
  [data map](https://github.com/phr4nky/phurax/blob/main/docs/data-classification.md) and [SBOM and CBOM](https://github.com/phr4nky/phurax/blob/main/docs/audit.md) from the CLI.
- **AI with guard rails.** [MCP tools](https://github.com/phr4nky/phurax/blob/main/docs/mcp.md) under the same access rules, and an
  [LLM gateway](https://github.com/phr4nky/phurax/blob/main/docs/llm.md) with PII redaction and tenant budgets.

All pages are listed in the [documentation](https://github.com/phr4nky/phurax#documentation). For
coding agents: [llms.txt](https://github.com/phr4nky/phurax/blob/main/llms.txt), and `cargo-phurax skill` installs the skill.

> Status: early (0.1). APIs may still change.

Licensed under either of Apache License, Version 2.0 or MIT license at your option.

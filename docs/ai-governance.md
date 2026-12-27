# AI governance

Every use of a model can be declared, with who may use it, which models and which data:

```toml
[llm.purposes.ticket-triage]
description = "Classifies support tickets for routing"
owner = "support-platform@example.com"   # required for risk = "high"
risk = "limited"                          # minimal | limited | high
models = ["claude", "local"]              # allowed; the first is its default
roles = ["support"]                       # the caller needs one of them …
permissions = ["tickets:read"]            # … and all of these
personal_data = "block"                   # redact (default) | block | allow
max_tokens = 500
tokens_per_day = 50000                    # per tenant, for this use
```

```rust
self.llm.chat(Chat::new().user(ticket).purpose("ticket-triage").on_behalf_of(&principal)).await?
```

- As soon as one use is declared, every call must name a declared one (`require_purpose`,
  configurable): no model call happens that is not in the register.
- A caller without the roles or permissions gets `403`; a model the use may not use is an error,
  also for fallbacks (they are skipped).
- `personal_data = "block"` refuses text with personal data (`400`) before anything is sent;
  `allow` sends it unchanged, for uses under a processing agreement.
- Kill switches: `[llm] enabled = false` or `Llm::set_enabled(false)` stops every call (`503`);
  `[llm.models.<name>] enabled = false` or `Llm::set_model_enabled(name, false)` takes a model out
  of service (requests go to its fallbacks); `[llm.purposes.<name>] enabled = false` stops one use.
  Runtime switches are audited; expose them behind an admin endpoint of your own.
- Refusals are audited with their reason (`caller`, `budget`, `personal_data`, `switched_off` …)
  and counted in `llm_refusals_total`.
- `Llm::register()` returns the AI register (models with host and fallbacks, declared uses with
  owner, risk, callers, data rules and budgets, personal data and budget settings; never keys)
  for reviews and records. In dev it is at `/q/dev/ai` (JSON: `/q/dev/ai.json`).
- `cargo-phurax aibom` writes it as an AI bill of materials (`aibom.cdx.json`, CycloneDX 1.6):
  models as `machine-learning-model` components with provider and host, each declared use with
  risk class, owner, callers and data rules, agents with their tools, and which depends on what.
  An agent's instructions appear only as SHA-256 and length (`phurax:instructions-sha256`), so a
  shared BOM does not hand out its system prompt; `[llm] aibom_prompts = true` writes them out.
  It lists what an AI governance review asks first; `--check` fails on the errors:

  ```text
    model    claude                   claude-opus-5-5 (anthropic)
    purpose  credit                   risk high
    ERROR    purpose:chat: no risk class: set [llm.purposes.chat] risk = "minimal", "limited" or "high" …
    ERROR    purpose:credit: a high-risk use needs records that cannot be altered unnoticed: `cargo-phurax add audit-trail` …
  ```

  Errors: calls that may name no declared use, a use without risk class, a high-risk use without
  the signed audit trail or open to every caller, an agent with tools outside a declared use.
  Notes: `limited` uses tell people they deal with an AI; `high` uses that send personal data
  unchanged keep the processing agreement and impact assessment with the record.
  The checks are practices that AI rules and standards share (for example the EU AI Act,
  ISO/IEC 42001, the NIST AI RMF, US state laws on high-risk AI); which apply depends on where
  the system is used. The obligations stay with whoever runs it; the BOM is the evidence.
  Findings name no regulation unless you opt in: `[llm] regulations = ["eu-ai-act"]` adds the
  EU AI Act's articles and its log retention (at least six months).

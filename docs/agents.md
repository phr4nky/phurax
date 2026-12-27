# Built for AI agents

Phurax is deliberately easy for coding agents to get right:

- **One way to do things.** Services, controllers, config, persistence – each has a single idiom.
- **Errors explain the fix.** Compile and startup errors name the attribute, property or environment
  variable to add.
- **Machine-readable introspection.** `cargo-phurax routes --json`, `/q/openapi`, and a JSON twin
  of every Dev UI page (`/q/dev/index.json`, `config.json`, `components.json`, `devservices.json`,
  `health.json`, `security.json`, `outbox.json`, `otel.json`).
- **Guard rails instead of guidelines.** An agent cannot forget authorization or a tenant filter;
  the build fails.
- **Instructions included.** Every generated project has an `AGENTS.md`, a `CLAUDE.md` that
  points to it, and the Phurax skill; this repository has [AGENTS.md](../AGENTS.md) and
  [llms.txt](../llms.txt).

## The Phurax skill

A [skill](https://agentskills.io) is a folder of instructions an agent loads when a task calls
for it. The Phurax skill teaches an agent the whole loop, from a new project to a deployed one:

```sh
cargo-phurax skill              # this project: .claude/skills (Claude Code) and .agents/skills (Codex)
cargo-phurax skill --global     # all your projects: the same directories in your home
cargo-phurax skill --dir DIR    # only into another skills directory
```

- **A short guide** (`SKILL.md`): the workflow, which access rule to choose, the rules the build
  enforces and how to react to them.
- **Recipes that are known to work** (`recipes/*.rs`): complete files for REST, tests, Postgres
  with tenants, events and jobs, and gRPC. They are compiled with every build of Phurax, and the
  REST recipe runs with its tests, so an agent copies code that matches the installed version.
- **A reference** (`references/reference.md`, the content of `llms.txt`): every feature with its
  exact attribute, config key and call.
- **Errors and their fixes** (`references/errors.md`): for each build and start error the right
  fix, and the wrong one that only silences it (such as `#[permit_all]` to get past the compiler).

The skill is embedded in `cargo-phurax`, so it always describes the version that is installed;
run `cargo-phurax skill` again after an update.

## One gate for "done"

```sh
cargo-phurax verify
```

runs the format check, clippy with `-D warnings` and the tests, then asks the application what
it exposes and prints every endpoint, RPC and tool that is callable without a login
(`--quantum` also fails on cryptography a quantum computer breaks that the application could
replace, see [quantum readiness](audit.md)):

```text
==> access rules
7 endpoints, 0 tools, 1 consumers, 2 jobs; every one declares its access rule.
1 public (callable without a login). Each must be public on purpose:
  PUBLIC GET /api/orders/currency (Orders::currency)

verify passed
```

It stops at the first failing step and says how to fix it. The generated `AGENTS.md` tells
agents to run it before they call work done; it is just as useful in CI.

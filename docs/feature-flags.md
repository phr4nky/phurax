# Feature flags

Switch features on for some tenants, roles or a share of users, and change that without a restart:

```toml
[flags.new-checkout]
enabled = true            # default false
tenants = ["acme"]        # only these tenants (default: every tenant)
roles = ["beta"]          # only callers with one of these roles …
permissions = ["beta:*"]  # … or one of these permissions (default: everyone)
percent = 20              # a share of users: the same users every time

[flags]
file = "/etc/app/flags.toml"   # optional; read again when it changes
refresh_secs = 10
```

```rust
#[inject] flags: Flags,

if self.flags.on("new-checkout", Some(&principal)) { … }
self.flags.require("new-checkout", Some(&principal))?;   // 404 when off
```

- **Off unless said otherwise.** A flag that is not configured is off (a warning is logged once).
  An endpoint behind a flag that is off answers `404`, as if it did not exist.
- **Stable shares.** `percent` picks users by a hash of the flag's name and their subject: the
  same answer on every instance and after restarts, and raising the percentage only adds users.
  Callers without login are outside any share below 100.
- **Without a restart.** `[flags] file` (e.g. a mounted ConfigMap) holds tables like
  `[new-checkout]` with the same keys. It is read at startup (a missing or broken file stops
  the start) and again when it changes; its flags replace those of the configuration. A file
  that does not parse later keeps the flags as they were and logs an error
  (`flags_reload_errors_total`). `flags.set(name, Flag::on())` changes a flag at runtime (tests,
  or an admin endpoint you protect yourself; audit `flags.set`).
- Metrics: `flags_evaluations_total{flag, on}` (unknown names are counted as `unknown`).

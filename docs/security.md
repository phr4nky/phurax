# Security model

## Deny by default, at compile time

Every endpoint must say who may call it. Forgetting it is a build error, not a vulnerability:

```text
error: endpoint `list` declares no access rule. Phurax is deny-by-default: add #[permit_all],
       #[authenticated], #[roles_allowed("role")] or #[permissions_allowed("resource:action")]
       to the method (or after #[controller] on the impl block)
```

Links that must work without a token, such as downloads from a mail, use
[`#[signed_url]`](signed-urls.md).

The compiler also rejects path placeholders without a matching parameter, two conflicting access
rules, role checks without an authentication mechanism, and injection of types that are not
components – each with a message that says how to fix it.

## Errors that do not leak

Handlers return `phurax::Result<T>`. Client errors become RFC 9457 problem-details responses.
Internal errors are logged with an error id; the client only gets the id.

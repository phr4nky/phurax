# TLS and mTLS

`cargo-phurax add tls`. Without the feature, `[server.tls]` and `[auth.mtls]` are a start error,
not ignored. The application terminates TLS itself, for traffic that must stay
encrypted inside the cluster (no sidecar, no plaintext hop after the ingress), and verified client
certificates become principals, so services pass the same access rules as users:

```sh
cargo-phurax pki ca                              # pki/ca.crt, pki/ca.key: ML-DSA-65 root
cargo-phurax pki issue billing.shop.internal     # pki/billing.shop.internal.{crt,key}
```

New projects ignore `/pki/` and `*.key` in git and Docker (`.gitignore`, `.dockerignore`). Keys are
refused where they would leak: in a git work tree that does not ignore them (or where git cannot
tell, e.g. git is missing), or in a Docker build context whose ignore files do not exclude them.
BuildKit reads `<Dockerfile>.dockerignore` next to a Dockerfile in place of `.dockerignore`, so
every ignore file of the context (`.dockerignore`, `Dockerfile.dockerignore`,
`prod.Dockerfile.dockerignore`, …) must exclude the keys, and a Dockerfile (`Dockerfile`,
`Containerfile`, `Dockerfile.prod`, `app.Dockerfile`, …) without its own ignore file needs a
`.dockerignore`. Every directory from the key's directory up to the project top counts as a possible
context, not only the nearest one. A Dockerfile in another directory of the project
(`docker/Dockerfile`) is checked as if it were built with the nearest directory above both it and
the key as context (`docker build -f docker/Dockerfile .`): its own `docker/Dockerfile.dockerignore`
(paths relative to that context), or else the context's `.dockerignore`, must exclude the keys.
Docker reads ignore patterns as Go regular expressions; a line it would match differently from a
glob (a class that can match `/` such as `[^x]`, a backslash before a letter or digit such as `\a`,
`^` outside a class) never counts as excluding a key and always as including it again. Use
`--dir` outside the repository, or `--allow-unignored` to turn the refusal into a warning.
`pki` starts git only from absolute `PATH` directories, never through `.` or an empty entry.
`pki issue` reads `ca.crt` and `ca.key` only as regular files (no symbolic link, at most 4 MiB) and
refuses to sign with a `ca.key` in a git work tree that tracks it in any letter case (it may have
come with the checkout, whose every reader holds it), does not ignore it, or cannot tell (`--allow-unignored`
signs with a warning instead). It warns about a `ca.key` that `pki ca` did not create for this
user, wherever it sits and whatever git says (it may have come with a downloaded source archive):
`pki ca` records each key it creates (by its SHA-256) under `$XDG_DATA_HOME/cargo-phurax/pki-ca`
(else `~/.local/share/cargo-phurax/pki-ca`, on Windows `%LOCALAPPDATA%\cargo-phurax\pki-ca`), and
`cargo-phurax pki trust-ca [--dir pki]` records a key you created elsewhere or with an older
version. It also warns anywhere when other users can read it (`pki ca` writes it with mode 600). `pki` never lets git discover a repository inside the key directory,
and writes no file through a symbolic link.

```toml
[server.tls]
cert_file = "/run/tls/tls.crt"         # PEM chain: ML-DSA, ECDSA, Ed25519 or RSA
key_file = "/run/tls/tls.key"
client_ca_file = "/run/tls/ca.crt"     # roots for client certificates
client_auth = "require"                # "none" (default), "optional" or "require"; also HTTP/3
client_crl_files = ["/run/tls/ca.crl"] # revocation lists (PEM or DER); needs client_auth

[auth.mtls.clients.billing]
name = "billing.shop.internal"         # a DNS name (SAN) the client certificate must carry exactly;
                                       # wildcard certificates and certificates naming several
                                       # clients stay anonymous; two clients with one name are a
                                       # startup error
roles = ["service"]
permissions = ["invoices:read"]
```

```rust
#[get("/invoices")]
#[roles_allowed("service")]
async fn list(&self, principal: Principal) -> Result<Vec<Invoice>> { … }   // subject "mtls:billing"
```

- **Post-quantum end to end:** certificates from `cargo-phurax pki` are signed with ML-DSA-65
  (FIPS 204), and key exchange follows `[network] post_quantum` (X25519MLKEM768), so neither the
  handshake signatures nor the session keys fall to a quantum computer. `--classic` creates an
  ECDSA P-256 CA for clients that cannot verify ML-DSA yet (browsers); keep those behind an
  ingress.
- **Calling another service:** the certificate goes into `[rest_clients.<name>.tls]`
  (`client_cert`, `client_key`, `ca_cert`); `pki issue` prints both sides of the configuration.
- **Deny by default:** without a certificate from `client_ca_file` the handshake fails
  (`require`). A valid certificate that names no `[auth.mtls.clients]` entry stays anonymous and is
  logged on `phurax::audit`. A bearer token or API key in the request wins over the certificate,
  so a service calling on behalf of a user acts as that user.
- **Rotation:** the certificate and key are read again when their files change (every `reload_secs`,
  60, compared by content), so cert-manager or a rotated Kubernetes secret take effect without a
  restart; a broken pair keeps the old one and logs a warning. `client_ca_file` is read again the
  same way (with or without `client_crl_files`): a root removed from the bundle no longer admits its
  client certificates, on new connections and on open ones; a bundle that does not load keeps the
  old one.
- **Revocation:** with `client_crl_files`, a revoked client certificate fails the handshake, and
  a certificate whose issuer has no list among the files is refused. Intermediates are checked
  too: a list of a root or upper CA among the files refuses the intermediates it revokes (a CA
  above the leaf issuer without a list of its own is not refused). The lists are read again when
  the files change (every `reload_secs`; by content, also when a copy keeps an older modification
  time), so a newly revoked certificate is refused without a restart; a changed list that does not
  load keeps the old one. An expired list (past its `nextUpdate`) refuses the client certificates
  of its issuer and every certificate under it (others with a current list still pass) and logs an error, so publish the next
  list before `nextUpdate`. No OCSP.
- **Open connections:** the certificate is checked again on every request of an open connection
  (TCP and HTTP/3). Once it is past its `notAfter`, or no longer verifies after a changed list or
  `client_ca_file` was loaded, the request gets `401` and the connection stays refused (HTTP/1.1
  connections are closed). The principal of a client certificate carries `revalidate_at` (at most
  15 minutes, or `notAfter` if earlier), so its WebSockets, streams, WebTransport sessions and
  WebSocket tickets end then and the client reconnects.
- **Browsers:** a browser sends its client certificate along with every request. Changing requests
  (not `GET`, `HEAD`, `OPTIONS`, `TRACE`) that name a configured client and that the browser marks
  as cross-site (`Sec-Fetch-Site`, or without it an `Origin` other than this server's `https` origin
  with the same host and port, `null` included) are refused with `403` (audit `mtls.cross_site`),
  and so are changing requests with neither header that look browser-made: with a `Cookie` or a
  browser `User-Agent` (`Mozilla/…`, `Opera/…`). Services that send none of these headers (their
  `User-Agent` names the client, such as `curl/…`) are not affected.
- **Certificate-bound tokens:** an access token with `cnf.x5t#S256` (RFC 8705) is accepted only
  when the request presents that client certificate (TCP or HTTP/3), else `401`. The principal of a
  client certificate carries its thumbprint the same way (`claims.cnf.x5t#S256`), so a WebSocket
  ticket issued to it opens a socket only on a connection with the same certificate.
- **Handlers and middleware** can read the verified certificate as the request extension
  `phurax::tls::PeerCertificate` (`der()`, `is_valid_for(name)`, `thumbprint()`); only the TLS
  server sets it.
- The handshake must finish within `handshake_timeout_secs` (10); on shutdown open connections
  get 30 seconds to finish.

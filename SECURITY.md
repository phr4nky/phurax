# Security policy

Security is the core promise of Phurax, so we take reports seriously.

## Supported versions

Phurax is pre-1.0. Security fixes go into the latest release only.

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through
[GitHub Security Advisories](https://github.com/phr4nky/phurax/security/advisories/new).

Include the affected version or commit, a description, steps to reproduce (ideally a minimal
application) and the impact you see. We aim to acknowledge reports within 3 working days and to
agree on a disclosure date with you. Credit is given in the advisory unless you prefer otherwise.

## Scope

In scope: the crates in this repository, including the generated code of the macros, the default
configuration and the CLI. Especially interesting:

- bypassing access rules (`#[permit_all]`, `#[authenticated]`, `#[roles_allowed]`),
- token validation flaws in `phurax-security`,
- SQL injection through `Repository` APIs,
- information leaks in error responses or logs,
- Dev Services or test helpers that can be enabled in production.

Out of scope: vulnerabilities in applications built with Phurax that stem from their own code,
and issues in third-party dependencies (please report those upstream; we will update quickly).

## Notes

- `crates/phurax-security/tests/fixtures/test-only-private.pem` and `test-only-private-2.pem` are
  throwaway RSA keys used only to sign tokens in tests. They protect nothing.
- The Keycloak Dev Service realm contains fixed development passwords and only runs in the
  `dev` and `test` profiles, bound to `127.0.0.1`.

## Verifying release binaries

Every `cargo-phurax` release archive is built by GitHub Actions from the tagged commit with
`--locked` and ships with a CycloneDX SBOM (`*.cdx.json`), SHA-256 checksums and a signed
[SLSA build provenance](https://slsa.dev/provenance) attestation. Verify an archive before use:

```sh
gh attestation verify cargo-phurax-v0.1.0-x86_64-unknown-linux-gnu.tar.gz --repo phr4nky/phurax \
  --signer-workflow phr4nky/phurax/.github/workflows/release.yml --source-ref refs/heads/main
```

The attestation proves which workflow, commit and runner produced the file. Releases are made
only by `release.yml` on a push to `main` (which then tags the commit), so the signature must come
from that workflow on `refs/heads/main`: `--repo` alone would also accept a signature made by any
workflow of the repository on any branch. To bind the archive to the release's commit too, add
`--source-digest "$(git rev-parse 'v0.1.0^{commit}')"`.

## Verifying container images

The example images on GHCR are built by the release workflow, signed keylessly with Sigstore and
carry SBOM and SLSA provenance attestations:

```sh
cosign verify ghcr.io/phr4nky/phurax-users:v0.1.0 \
  --certificate-identity 'https://github.com/phr4nky/phurax/.github/workflows/release.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/phr4nky/phurax-users:v0.1.0 --repo phr4nky/phurax \
  --signer-workflow phr4nky/phurax/.github/workflows/release.yml --source-ref refs/heads/main
```

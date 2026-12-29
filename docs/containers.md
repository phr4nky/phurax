# Container images

`examples/Dockerfile` builds any example into a small distroless image that runs as a non-root
user, with base images pinned by digest and `cargo build --locked`. The binary, `phurax.toml` and
the migrations belong to root and are read-only for that user:

```sh
docker build -f examples/Dockerfile --build-arg EXAMPLE=users -t users .
```

Releases publish `ghcr.io/phr4nky/phurax-hello` and `ghcr.io/phr4nky/phurax-users` for amd64 and
arm64, signed with Sigstore (keyless) and with SBOM and SLSA provenance attestations – see
[SECURITY.md](../SECURITY.md#verifying-container-images).

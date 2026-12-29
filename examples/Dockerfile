# syntax=docker/dockerfile:1
# Container image for an example application:
#   docker build -f examples/Dockerfile --build-arg EXAMPLE=users -t phurax-users .
#
# - base images pinned by digest (updated by Dependabot)
# - `cargo build --locked`: exactly the reviewed Cargo.lock
# - runtime: distroless, no shell or package manager, non-root user that
#   cannot change the binary, its configuration or the migrations (owned by
#   root, read-only for everyone else)
ARG EXAMPLE=hello

FROM rust:1.100-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS build
ARG EXAMPLE
# Own build directory per platform: a shared one mixes up their binaries.
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=target-$TARGETARCH,target=/src/target \
    cargo build --release --locked -p "$EXAMPLE" \
    && mkdir -p /out/app \
    && cp "target/release/$EXAMPLE" /out/app/server \
    && cp "examples/$EXAMPLE/phurax.toml" /out/app/ \
    && if [ -d "examples/$EXAMPLE/migrations" ]; then cp -r "examples/$EXAMPLE/migrations" /out/app/; fi \
    && chmod -R go-w /out/app

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
# Owned by root, /app included: WORKDIR first would create /app as the
# image's user (nonroot), who could then replace the files in it.
COPY --from=build --chown=0:0 /out/app /app
WORKDIR /app
ENV PHURAX_PROFILE=prod
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/app/server"]

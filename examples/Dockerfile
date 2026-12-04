# syntax=docker/dockerfile:1
# Container image for an example application:
#   docker build -f examples/Dockerfile --build-arg EXAMPLE=users -t phurax-users .
#
# - base images pinned by digest (updated by Dependabot)
# - `cargo build --locked`: exactly the reviewed Cargo.lock
# - runtime: distroless, no shell or package manager, non-root user
ARG EXAMPLE=hello

FROM rust:1.94-slim-bookworm@sha256:cf9dd0ec73e75f827fe59123fff9dc65af1a1c8363c3c31ee8d7f8ad0b6a5fb2 AS build
ARG EXAMPLE
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p "$EXAMPLE" \
    && mkdir -p /out/app \
    && cp "target/release/$EXAMPLE" /out/app/server \
    && cp "examples/$EXAMPLE/phurax.toml" /out/app/ \
    && if [ -d "examples/$EXAMPLE/migrations" ]; then cp -r "examples/$EXAMPLE/migrations" /out/app/; fi

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
WORKDIR /app
COPY --from=build --chown=nonroot:nonroot /out/app /app
ENV PHURAX_PROFILE=prod
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/app/server"]

# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM rust:1.100-slim-trixie AS builder

ARG BUILDARCH
ARG TARGETARCH
WORKDIR /app

RUN set -eu; \
    extra_pkgs="musl-tools"; \
    if [ "${BUILDARCH:-amd64}" = "amd64" ] && [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
        extra_pkgs="gcc-aarch64-linux-gnu"; \
    elif [ "${BUILDARCH:-amd64}" = "arm64" ] && [ "${TARGETARCH:-amd64}" = "amd64" ]; then \
        extra_pkgs="gcc-x86-64-linux-gnu"; \
    fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends ${extra_pkgs}; \
    rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY templates ./templates

RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
        amd64) target="x86_64-unknown-linux-musl" ;; \
        arm64) target="aarch64-unknown-linux-musl" ;; \
        *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    if [ "${BUILDARCH:-amd64}" = "amd64" ] && [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="aarch64-linux-gnu-gcc"; \
    elif [ "${BUILDARCH:-amd64}" = "arm64" ] && [ "${TARGETARCH:-amd64}" = "amd64" ]; then \
        export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="x86_64-linux-gnu-gcc"; \
    fi; \
    rustup target add "$target"; \
    cargo build --release --locked --target "$target"; \
    mkdir -p /out; \
    cp "/app/target/${target}/release/rs-auth" /out/rs-auth

FROM gcr.io/distroless/static-debian13:nonroot

LABEL org.opencontainers.image.source="https://github.com/aaronburt/rs-auth" \
      org.opencontainers.image.description="Minimal zero-disk Traefik forward-auth login portal" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/rs-auth /usr/local/bin/rs-auth

EXPOSE 9091

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/rs-auth", "healthcheck", "--config", "/config/config.toml"]

ENTRYPOINT ["/usr/local/bin/rs-auth"]
CMD ["serve", "--config", "/config/config.toml"]

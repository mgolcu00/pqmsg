# syntax=docker/dockerfile:1
#
# pqmsg in one image: the server, the CLI and the live web demo.
#   docker run -p 7400:7400 -v pqmsg-data:/data ghcr.io/mgolcu00/pqmsg
# then open http://localhost:7400
#
# BuildKit (docker buildx) fills in the platform arguments. With the legacy
# builder pass them yourself, e.g.
#   docker build --build-arg BUILDPLATFORM=linux/arm64 --build-arg TARGETARCH=arm64 .

ARG BUILDPLATFORM

# ---- web demo: the client engine compiled to WebAssembly + the TS SDK.
# The output is the same on every platform, so it is built once, natively.
FROM --platform=$BUILDPLATFORM rust:1-bookworm AS web
RUN rustup target add wasm32-unknown-unknown \
 && cargo install wasm-bindgen-cli --version 0.2.130 --locked \
 && apt-get update && apt-get install -y --no-install-recommends nodejs npm \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN ./scripts/build-web.sh

# ---- server and CLI: static musl binaries. There is no C code anywhere, so
# Rust's own linker cross-compiles them for any target without emulation.
FROM --platform=$BUILDPLATFORM rust:1-alpine AS build
ARG TARGETARCH
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN case "$TARGETARCH" in \
      amd64) T=x86_64-unknown-linux-musl ;; \
      arm64) T=aarch64-unknown-linux-musl ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && rustup target add "$T" \
 && if [ "$T" != "$(rustc -vV | sed -n 's/^host: //p')" ]; then \
      export "CARGO_TARGET_$(echo "$T" | tr 'a-z-' 'A-Z_')_LINKER=rust-lld"; \
    fi \
 && cargo build --release --locked --target "$T" -p pqmsg-server -p pqmsg-cli \
 && mkdir -p /out/data \
 && cp "target/$T/release/pqmsgd" "target/$T/release/pqmsg" /out/

# ---- the image: two binaries and some static files
FROM scratch
COPY --from=build /out/pqmsgd /out/pqmsg /usr/local/bin/
COPY --from=build --chown=65534:65534 /out/data /data
COPY --from=web /src/web /web
ENV PQMSG_LISTEN=0.0.0.0:7400 \
    PQMSG_DATA=/data \
    PQMSG_WEB=/web \
    PQMSG_HOME=/data/cli
USER 65534:65534
VOLUME /data
EXPOSE 7400
HEALTHCHECK --interval=30s --timeout=5s CMD ["/usr/local/bin/pqmsgd", "--health"]
ENTRYPOINT ["/usr/local/bin/pqmsgd"]

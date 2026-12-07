# syntax=docker/dockerfile:1
#
# pqmsg in one image: the server, the CLI and the live web demo.
#   docker run -p 7400:7400 -v pqmsg-data:/data ghcr.io/mgolcu00/pqmsg
# then open http://localhost:7400

# ---- web demo: the client engine compiled to WebAssembly + the TS SDK
FROM rust:1-bookworm AS web
RUN rustup target add wasm32-unknown-unknown \
 && cargo install wasm-bindgen-cli --version 0.2.130 --locked \
 && apt-get update && apt-get install -y --no-install-recommends nodejs npm \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN ./scripts/build-web.sh

# ---- server and CLI: static musl binaries, no C code anywhere
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p pqmsg-server -p pqmsg-cli \
 && mkdir -p /out/data \
 && cp target/release/pqmsgd target/release/pqmsg /out/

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

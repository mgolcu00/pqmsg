# Contributing

Thank you for looking. Issues and pull requests are welcome.

Before you open a pull request:

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
./scripts/build-web.sh     # if you touched the client, wasm or web code
```

A few rules the code keeps:

- No `unsafe`, and no dependency that builds C code.
- `pqmsg-proto` and `pqmsg-store` have no dependencies; keep it that way.
- Anything that changes bytes on the wire or on disk needs a matching change
  in [docs/PROTOCOL.md](docs/PROTOCOL.md) and a test.
- Security problems go through private reporting, not issues: see
  [SECURITY.md](SECURITY.md).

By contributing you agree that your work is dual-licensed under MIT and
Apache 2.0, like the rest of the project.

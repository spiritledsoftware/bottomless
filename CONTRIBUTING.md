# Contributing to bottomless

Thanks for helping. `bottomless` is early, so bug reports, performance measurements, and test cases are as valuable as
code. By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting bugs and asking for features

Open a [GitHub issue](https://github.com/spiritledsoftware/bottomless/issues/new) with reproduction steps. For a bug,
include `bottomless --version`, your OS/architecture, storage provider, and `bottomless doctor` output with secrets
removed. Report security problems privately instead, as [SECURITY.md](SECURITY.md) explains.

## Before you write code

For anything larger than a small fix, open an issue first, or comment on one, so we agree on the design before you
spend time on it. Architecture decisions live in [docs/adr/](docs/adr/), system design lives in
[docs/DESIGN.md](docs/DESIGN.md), and [GLOSSARY.md](GLOSSARY.md) defines the canonical vocabulary used across code,
CLI output, and docs.

## Setting up

You need:

- Rust (edition 2024, via [rustup](https://rustup.rs))
- macOS (`macFUSE 5.5+` for live FUSE tests) or Linux (`fuse3` package for live FUSE tests)
- Optional: Node.js 24+ and pnpm 12+ for editing `site/`

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Read [AGENTS.md](AGENTS.md) before making changes.

## Making a change

- Keep a pull request focused on one change, with tests for what it fixes or adds.
- Keep modules deep behind the four explicit seams in `bottomless-core` (`Vfs`, `RemoteStore`, `KeyStore`, `Clock`).
- Use canonical `GLOSSARY.md` terms (**Volume**, **Chunk**, **Pack**, **Inline Payload**, **Local Cache**, **Dirty Chunk**, **Pin**, **Hydrate**, **Evict**, **Lease**) and avoid the listed `_Avoid_` synonyms in code, comments, CLI output, and docs.
- Never write secrets or credentials into `config.toml`, CLI argv, or logs.
- Update `README.md`, `GLOSSARY.md`, or `site/src/content/docs/` when changing user-facing behavior. Record hard-to-reverse architectural decisions in `docs/adr/`.
- Title pull requests as a [Conventional Commit](https://www.conventionalcommits.org): `feat: ...` for user-visible additions, `fix: ...` for bug fixes, or `docs:`, `perf:`, `revert:`, `refactor:`, `test:`, `build:`, `ci:`, `chore:`, `style:`. A scope is optional (`fix(fuse): ...`), and `!` after the type (`feat!: ...`) marks a breaking change. Pull requests are squashed on merge, so the PR title becomes the commit subject on `main`, and the `Conventional Commit title` check enforces this format.

AI-assisted contributions are welcome; `bottomless` itself is built that way. You are responsible for what you submit:
read it, test it, and be ready to explain it.

## Releases

Releases are automated with [release-please](https://github.com/googleapis/release-please). Each merge to `main`
updates a release pull request that bumps the workspace version in `Cargo.toml` (and syncs `Cargo.lock`) and adds
user-facing changes to `CHANGELOG.md`: `feat`, `fix`, `perf`, `revert`, and `docs` titles each get a line; others stay
hidden. Until 1.0, `feat` and breaking changes bump the minor version and `fix` bumps the patch version.

Merging the release pull request tags the version and creates a draft GitHub release. The `Release` workflow then builds
static Linux musl binaries (`x86_64` and `aarch64`) and macOS binaries (`aarch64` and `x86_64`), smoke-tests
`install.sh`, attests build provenance, uploads the tarballs + `SHA256SUMS` + `install.sh` and publishes the release,
and lands the updated Homebrew formula rendered by `scripts/homebrew-formula.sh` in
[spiritledsoftware/homebrew-tap](https://github.com/spiritledsoftware/homebrew-tap) via the `Homebrew` workflow.

- Change the Homebrew formula in `scripts/homebrew-formula.sh`, never directly in the tap.
- If a release step fails, fix it and dispatch `Release` with the tag (`gh workflow run release.yml -f tag=v0.1.0`): it picks up idempotently where the release stands.
- To update the tap alone, dispatch `Homebrew` with the tag (`gh workflow run homebrew.yml -f tag=v0.1.0`).
- To release a specific version instead of the one proposed, put `Release-As: 0.2.0` in the body of a commit on `main`.

## License

`bottomless` is dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Contributions
are accepted under the same terms.

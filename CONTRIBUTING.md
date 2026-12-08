# Contributing to paseka-gate

Thanks for helping. The organization-wide guide is
[pasekahq/.github CONTRIBUTING](https://github.com/pasekahq/.github/blob/main/CONTRIBUTING.md);
this file adds what is specific to `paseka-gate`. Coding agents (and humans) also follow
[AGENTS.md](AGENTS.md): layout, commands, contracts, budgets.

## Before you start
- Read [docs/concept/CONCEPT.md](docs/concept/CONCEPT.md) (owner decisions, binding),
  [docs/PROTOCOL.md](docs/PROTOCOL.md) and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
- Bugs and feature ideas: open an issue first. Protocol, contract or security-property changes
  need an ADR in `docs/adr/` (template in `docs/adr/README.md`) before or with the code.
  `contracts/` only grow.
- Security issues: never in public issues, see [SECURITY.md](SECURITY.md).

## Checks
```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 ci/broad_check.py
cargo deny check advisories bans licenses sources
```
CI also runs gitleaks over the full history, MSRV, the static musl build with size and dependency
budgets, the conformance attacks and a reproducible-build check. A change under `.github/` also runs
workflow-lint: zizmor (findings go to code scanning) and actionlint (errors fail the check). `main`
is protected: every change lands through a pull request with green CI.
Link the issue in the PR description with `Fixes #N` so it closes on merge.

## License
`paseka-gate` is licensed under [AGPL-3.0-only](LICENSE). Contributions are accepted under that license.
There is no CLA and no sign-off is required.

# Contributing to MCP Auth

This repository contains shared development snapshots of MCP Auth. While it is private, access is limited to authorized collaborators; repository access and visibility are managed separately from the MIT license.

## Workflow

- Base proposed changes on the current shared version and work on a separate branch where practical. Keep `main` for reviewed snapshots; propose changes for review rather than pushing directly to it.
- Keep changes focused. Describe the problem, intended behavior, affected public contracts and any security or migration implications.
- Use a pull request or another review arrangement agreed with the maintainer. Do not assume a contribution is accepted or released until it has been reviewed and integrated. The maintainer may integrate contributions into the development project before publishing the next shared snapshot.
- Keep documentation aligned with the actual public API in `mcp_simple_auth.api`. Update relevant guides and the [changelog](CHANGELOG.md) when behavior or public contracts change; follow the [versioning policy](README.md#versioning).
- Preserve the existing [MIT license](LICENSE) and upstream attribution. Do not submit third-party material without the necessary rights.

## Local verification

Use Python 3.11 or later and an isolated virtual environment. Install the project and the development dependencies declared in `pyproject.toml` as required for the proposed change. Follow the relevant checks in [Validation](docs/validation.md), using temporary databases and disposable services. Record the checks actually performed, their results and any checks not run. Do not rely on a remote CI workflow being enabled.

For changes involving authentication, authorization, token storage, TOTP, audit or administration, consider both successful operations and denied or invalid requests. Do not weaken trust boundaries to simplify a test.

## Sensitive information

Never commit private deployment details, real credentials, environment secrets, database files, tokens, private keys or personal audit data. Use non-sensitive fixtures. Report vulnerabilities through the private process in [SECURITY.md](SECURITY.md), not ordinary issue or pull request comments.

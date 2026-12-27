# MCP Simple Auth

**Version 0.9.3 — First stable release**

All twelve MCP tools, including the five [administrative diagnostics](docs/api-reference.md#administrative-diagnostics), passed live operational validation on 27 December 2026.
Python orders 0.9.3 below 0.9.24. For an existing installation, select the
exact 0.9.3 build or pin its Git commit explicitly instead of relying on
automatic upgrade selection.

A Python library for adding OAuth authentication and authorization to Model Context Protocol (MCP) servers using Streamable HTTP. It supports a built-in single account, trusted external identity providers, optional TOTP, and either a single-account policy or granular authorization. The included demo uses one ASGI worker, one HTTP port and persistent SQLite storage.

The `mcp-simple-auth` distribution provides the `mcp_simple_auth` package.
Run the demo with `mcp-simple-auth` and manage TOTP locally with
`mcp-simple-auth-totp`. The shared repository is `boboao81/mcp-simple-auth`.

## Architecture

- `create_app()` combines OAuth and MCP in one Starlette ASGI application.
- `create_admin_app()` can serve the optional web console independently.
- Direct access-token verification through the existing OAuth provider, including resource/audience checks.
- SQLite stores OAuth clients, authorization codes, access and refresh token digests, metadata and login state, plus TOTP, audit and optional RBAC data.
- Authentication and authorization are independent; granular access requires explicit grants or an external policy. The optional console and operator API are separate from MCP grants.
- MCP Python SDK 2.4.1, Streamable HTTP, PKCE and dynamic client registration.
- The optional demo uses Uvicorn. Compose runs it in one container with a named volume (`auth-data`).

The library requires neither Docker nor a checkout, environment file or demo
process. Applications supply configuration and modules in Python. Use the
repository for the host utility `configure.py` and deployment examples.

## Install the library

Use Python 3.11 or later in a virtual environment. Choose one installation method.

```bash
pip install .                                      # local checkout
pip install -e .                                   # editable checkout
pip install "mcp-simple-auth @ git+https://github.com/boboao81/mcp-simple-auth.git@main"
# Private repository, with an authorized GitHub SSH key:
pip install "mcp-simple-auth @ git+ssh://git@github.com/boboao81/mcp-simple-auth.git@main"
```

For private HTTPS access use a Git credential helper. Keep credentials out of installation URLs. See [Getting started](docs/getting-started.md) for installing a pinned commit.

## Documentation

- [Getting started](docs/getting-started.md) — Installation, configuration and the public Python entry point.
- [Authentication providers](docs/authentication-providers.md) — Identity contracts and external adapters.
- [Authorization providers](docs/authorization-providers.md) — Policy decisions, permissions and SQLite RBAC.
- [MCP modules](docs/mcp-modules.md) — Native SDK registration, request context and constraints.
- [Administration](docs/administration.md) — Provider capabilities, operation contracts and operator API.
- [Web console](docs/web-console.md) — Optional integration, login and web administration.
- [API reference](docs/api-reference.md) — Public exports, factory signatures and diagnostics.
- [Security](docs/security.md) — Authentication limits, TOTP, OAuth, audit and trust boundaries.
- [Deployment](docs/deployment.md) — Native Python, Docker demo, reverse proxy and configuration.
- [Validation](docs/validation.md) — Test procedures, deployment observations and live acceptance results.
- [Changelog](CHANGELOG.md) — Historical development milestones.
- [Security policy](SECURITY.md) — Private vulnerability reporting and deployment boundaries.
- [Contributing](CONTRIBUTING.md) — Development workflow and review guidance.

## Current limitations

See [Security and audit](docs/security.md#current-limitations) for deployment boundaries and [Validation](docs/validation.md) for verified functionality and remaining integration checks. This release is not a production security certification.

## Versioning

The [public contract](docs/api-reference.md) covers the documented exports of
`mcp_simple_auth.api`, their call signatures, return values and failure semantics.
Internal imports, SDK manager attributes, SQLite layout and console HTML can
change independently. External packages should depend on the distribution
and declare the versions they have verified. During 0.x development, patch versions
are reserved for compatible fixes. Changes to public contracts require a
minor version increment and release notes. Starting with 1.0.0, follow
Semantic Versioning 2.0.0 with major increments for incompatible API
changes, minor increments for compatible additions and patch increments
for compatible fixes. Pin a commit for reproducible deployments.

The 0.9.2 milestone consolidated existing interfaces, followed by independent testing and corrections in the 0.9.2x milestones. Version 0.9.3 is the first stable release for external integration. Functional development is paused while external feedback is collected.

## History and license

See [CHANGELOG.md](CHANGELOG.md) for the development history. Historical version numbers are retained as originally used.

Derived from the official [MCP Python SDK simple-auth example (v1.29.0)](https://github.com/modelcontextprotocol/python-sdk/tree/v1.29.0/examples/servers/simple-auth).
MIT license; see [LICENSE](LICENSE).

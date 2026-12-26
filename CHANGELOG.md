# Changelog

Development milestones for MCP Auth, most recent first, in original development order. This shared repository begins with the 0.9.1 snapshot; the earlier milestones are historical notes, not commits in this repository. Historical version numbers are preserved, including those that do not sort chronologically under Semantic Versioning. These entries describe development milestones, not necessarily Git tags or published releases. See [Validation](docs/validation.md) for the corresponding recorded checks and their limitations.

## 0.9.1

- Section navigation, contextual tables and guided permission rules in the admin console.

## 0.9.0

- Consolidated ASGI packaging and direct verification.

## 0.8.81

- Preserve the browser Origin on same-origin console form submissions.

## 0.8.8

- Optional integrated or standalone ASGI administration console.

## 0.8.7

- Optional provider administration, checked operator API and targeted change audit.

## 0.8.6

- Read-only MCP request context and contextual permission helpers for external modules.

## 0.8.52

- Request-scoped audit addresses, explicit proxy trust and an exact client IP filter.

## 0.8.51

- Argon2id generation, escaped Jinja2 pages, request-local identity reuse and authentication timeouts.

## 0.8.5

- Optional SQLite RBAC, transactional Python administration and effective grant diagnostics.

## 0.8.4

- Central MCP authorization, denial audit and current-caller policy diagnostics.

## 0.8.3

- Native MCP modules, explicit selection and declarative permission identifiers.

## 0.8.2

- Standardize synchronous and asynchronous provider integration and account status checks.

## 0.8.1

- Scope grants, second factors, access history and revocation by identity.

## 0.8.0

- Configurable MCP identity, shared HTTP authority checks and persistent authentication limits.

## 0.7.0

- Separate the reusable ASGI factory and Python configuration from the demo; isolated integration tests and all six live ChatGPT tools validated.

## 0.6.31

- Enable SDK resource validation alongside the existing DirectTokenVerifier check.

## 0.6.3

- Organize demo and diagnostic tools in the tools subpackage.

## 0.6.2

- SHA-256 storage for OAuth access and refresh tokens; existing-grant migration and real-client refresh validated.

## 0.6.1

- Persistent access audit, read-only event history and real-client refresh/audit validation.

## 0.6.0

- Modular primary authentication and request-scoped diagnostic tools.

## 0.5.4

- Optional per-request OAuth diagnostics; real-client TOTP and automatic refresh validated.

## 0.5.3

- Standalone host utility for initializing and replacing the Fernet key.

## 0.5.2

- Password-gated browser enrollment and persistent TOTP states.

## 0.5.1

- Configurable TOTP QR issuer.

## 0.5.0

- Optional TOTP with local administration and atomic grant revocation.

## 0.4.0

- MCPServer and native refresh token resource binding with SDK 2.4.1.

## 0.3.1

- Single-use rotating refresh tokens in SQLite.

## 0.3.0

- Unified ASGI server, configurable public URL and prefix, one container.

## 0.2.0

- SQLite persistence.

## 0.1.0

- Standalone Python OAuth and MCP servers with Docker.

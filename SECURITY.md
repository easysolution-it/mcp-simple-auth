# Security policy

## Development status

This repository contains a shared development snapshot of MCP Auth (0.9.1). The 0.x series is under development; this is not a declaration of production readiness or a guaranteed support window for any version. See [Validation](docs/validation.md) for the recorded checks and [Security and audit](docs/security.md) for technical boundaries.

## Reporting a vulnerability

Report suspected vulnerabilities privately to the maintainer through an existing trusted communication channel. If GitHub private vulnerability reporting is enabled for the repository, that is another possible private channel. Do not post sensitive details in issues, pull requests or public discussions.

Include the affected version or commit, relevant configuration with secrets removed, the expected and observed behavior, and enough information to reproduce the issue in an authorized test environment. Describe possible impact and any known mitigation. Never include live credentials, tokens, private keys, TOTP enrollment material, personal data or copies of a live authentication database.

Test only systems you own or have explicit permission to assess. Do not access other users' data, disrupt services or test against a live deployment without authorization. Coordinate any disclosure with the maintainer privately. No response-time or fix-time commitment is stated here.

## Deployment responsibilities

Use trusted HTTPS termination, keep the backend restricted, protect configuration and SQLite backups, and use only trusted in-process providers and modules. Keep diagnostic and administrative access limited. Review granular permissions and proxy trust explicitly before enabling them. Follow the [deployment guide](docs/deployment.md) and [security guide](docs/security.md); neither constitutes a security certification.

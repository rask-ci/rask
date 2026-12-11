# Contributing to Rask

Thank you for your interest in Rask.

## Bug Reports & Feature Requests

Bug reports, questions, and feature requests are welcome via **GitHub Issues**.

When reporting a bug, please include:
- The Rask version (`rask-host --version`) or commit SHA.
- Host OS, kernel version (`uname -a`), and filesystem details (`/var/lib/rask`).
- Guest OS (`rask-os=linux` or `rask-os=windows`) and minimal steps or workflow YAML to reproduce the issue.
- Relevant `rask-host` or `journalctl -u rask-host.service` logs (redacting any tokens, keys, or secrets).

## Security Vulnerabilities

Please do **not** open a public GitHub issue for security bugs. Follow [SECURITY.md](SECURITY.md) instead.

## Pull Requests

Rask is **source-available** under the [Elastic License 2.0](LICENSE) and is **not open-contribution**: external code pull requests are not accepted at this time so copyright remains clearly under a single owner.

Unsolicited pull requests will be closed without merging. If you found a bug or have an improvement in mind, please open an issue describing the problem and desired behavior instead.

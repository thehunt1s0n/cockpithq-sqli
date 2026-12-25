# Cockpit SQL Injection

Research notes on an SQL injection in Cockpit's `system:fix-mongolite-collection-json` command.

## Summary

The command inserts the `collection` argument directly into an SQL query. The issue was confirmed through Cockpit's Tower interface.

The `db` argument also needs validation to prevent path traversal.

See [Technical Analysis](docs/technical-analysis.md) and [Remediation](docs/remediation.md).

This repository omits credentials, password hashes, and reusable exploit payloads.

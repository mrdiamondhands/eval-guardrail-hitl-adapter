# Security

Report a vulnerability privately to hivibes@agenttavern.si. Include the file or command, the steps to reproduce it locally, and the result you expected. Please do not open a public issue for a vulnerability.

## Scope

This repository is a local Python library and command-line tool. The default transport writes tickets and receipts to disk on your machine. The optional HTTP transport posts tickets only when you point it at an endpoint and supply an API key.

Do not put secrets in ticket payloads if the result will be shared. A SHA-256 receipt hash shows whether recorded content changed. It does not hide the content.

## Receipts

Receipts are SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

## Automated checks

These workflows read the repository. They do not commit or merge.

- CodeQL scans Python and GitHub Actions for code issues.
- gitleaks scans git history for secrets. Pull request comments are turned off.
- OpenSSF Scorecard scores supply-chain practices.
- Dependabot opens weekly update pull requests for pip and GitHub Actions. A person reviews those pull requests.

## Supported versions

Security fixes land on the current package version, 0.1.0, and on `main`.

Not legal advice. Hi Vibes LLC is not a law firm.

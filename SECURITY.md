# Security Policy

## Supported Versions

Security fixes are released for the latest minor version. oauthkit is
pre-1.0, so upgrade to the latest release to receive fixes.

## Reporting a Vulnerability

Please report vulnerabilities privately, by either:

- [GitHub private vulnerability reporting](https://github.com/opensecurity-dev/oauthkit/security/advisories/new), or
- email to [security@opensecurity.dev](mailto:security@opensecurity.dev).

Do not open a public issue for a vulnerability.

Include the affected version, a description of the issue, and steps or code to
reproduce it. We acknowledge reports within 3 business days and keep you
informed as we investigate and fix.

## Disclosure

Fixes are released as a new version with a GitHub security advisory and a CVE
where one applies. We credit reporters unless they ask us not to.

## Dependencies

CI runs govulncheck on every change and weekly, so newly disclosed
vulnerabilities in dependencies are found even when the code has not changed.

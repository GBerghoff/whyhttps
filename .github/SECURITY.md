# Security Policy

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Use GitHub's private vulnerability reporting on the [Security tab](https://github.com/GBerghoff/whyhttps/security) ("Report a vulnerability") with reproduction steps and affected versions.

## Handling of Credentials and Untrusted Endpoints

- URL userinfo, token-like query parameters, proxy passwords, and auth/cookie headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, etc.) are redacted as `[REDACTED]` before rendering or writing JSON reports.
- Saved snapshots (`-o` / `--output`) are written with `0600` permissions. They still record hostnames, IP addresses, certificate chains, and non-sensitive response headers, so review snapshots before sharing publicly.
- Terminal control sequences (ANSI CSI / OSC) from untrusted certificates, banners, and HTTP headers are stripped before output.

# Roadmap

## v0.1.0 (Current)

- End-to-end 5-stage diagnostic pipeline:
  1. Local environment checks (`/etc/hosts` or Windows `hosts`, proxy env vars with `NO_PROXY` matching and credential redaction, `SSL_CERT_FILE` / `SSL_CERT_DIR` / Node/Python/curl CA env overrides).
  2. DNS resolution (`A`, `AAAA`, `CNAME`), loopback/private/link-local hints, and parallel IPv4/IPv6 TCP reachability to catch IPv6 blackholes.
  3. TCP and HTTP `CONNECT` proxy tunnel checks.
  4. TLS handshake and X.509 certificate chain doctor: wire-order chain inspection, AIA missing-intermediate detection, SAN hostname mismatch, expiry/not-before checks, untrusted/self-signed CAs, TLS version/cipher/ALPN, and mTLS client-certificate detection (TLS 1.2 and TLS 1.3).
  5. HTTP redirect tracing (loops, HTTPS-to-HTTP downgrades, cross-origin `Authorization` stripping), timing waterfall (DNS, TCP, TLS, TTFB, Total), and optional CORS preflight (`OPTIONS`) simulation.
- Plain-English root cause diagnosis and remediation per failure mode.
- Default Lipgloss terminal output (`NO_COLOR` and pipe aware), `--short` summary, deterministic `--json` schema, and semantic exit codes (`0`..`7`).
- Interactive Bubble Tea v2 TUI (`--tui` / `whyhttps tui <url>`) with stage tabs, `--compare` diffing, and `r` re-probe.
- Bundled AI coding agent skill (`skills/whyhttps/SKILL.md`).

## v0.2.0 (Planned)

- HTTP/3 (QUIC) reachability and ALPN probe.
- Opt-in OCSP/CRL certificate revocation checks.
- SOCKS5 proxy support (`ALL_PROXY=socks5://...`).
- Batch diagnostics for multiple targets from stdin or flags.

## v0.3.0 (Planned)

- STARTTLS inspection for SMTP, IMAP, and PostgreSQL endpoints.
- Saved diagnostic snapshots and cross-environment diffing.
- GitHub Actions wrapper for post-deploy endpoint checks.

## Non-Goals

- Load testing or HTTP benchmarking.
- Replacing `curl` as a general-purpose HTTP client.
- Vulnerability scanning or cipher-enumeration auditing.

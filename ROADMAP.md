# Roadmap

## v0.3.0 (Current)

- End-to-end diagnostic pipeline:
  1. Local environment checks (`/etc/hosts` or Windows `hosts`, HTTP/HTTPS/SOCKS5 proxy env vars and `--proxy` with `NO_PROXY` matching and credential redaction, `SSL_CERT_FILE` / `SSL_CERT_DIR` / Node/Python/curl CA env overrides).
  2. DNS resolution (`A`, `AAAA`, `CNAME`), loopback/private/link-local hints, and parallel IPv4/IPv6 TCP reachability to catch IPv6 blackholes.
  3. TCP, HTTP `CONNECT`, and SOCKS5 (`socks5://`, `socks5h://`) proxy tunnel checks.
  4. STARTTLS negotiation (`smtp://`, `imap://`, `postgres://`, `--starttls auto|smtp|imap|postgres`) feeding the full TLS/X.509 verifier while skipping HTTP/CORS cleanly.
  5. TLS handshake and X.509 certificate chain doctor: wire-order chain inspection, AIA missing-intermediate detection, corporate TLS inspection/MITM detection, classical curve fallback on post-quantum resets, SAN hostname mismatch, expiry/not-before checks, opt-in `--ocsp` revocation checks (with CRL fallback), untrusted/self-signed CAs, TLS version/cipher/ALPN, and mTLS client-certificate detection (TLS 1.2 and TLS 1.3).
  6. HTTP redirect tracing (loops, HTTPS-to-HTTP downgrades, cross-origin `Authorization` stripping), `Alt-Svc: h3` hint detection, timing waterfall (DNS, TCP, TLS, TTFB, Total), optional CORS preflight (`OPTIONS`) simulation, and opt-in `--http3` (QUIC/UDP) reachability checks.
- Output formats and CI tooling: Lipgloss terminal output (`NO_COLOR` and pipe aware), `--short`, `--md`, deterministic `--json`, saved JSON snapshots (`-o/--output`), file-aware `--compare`, semantic exit codes (`0`..`7`), and a composite GitHub Action (`action.yml`).
- Multi-target concurrent batch mode via positional args or `--input <file|->` with `--concurrency`.
- Interactive Bubble Tea v2 TUI (`--tui` / `whyhttps tui <url>`) with stage tabs, `--compare` diffing, live `r` re-probe, and `[` / `]` demo cycling.
- Self-contained offline diagnostic lab (`whyhttps demo`, `whyhttps demo --tui`, `whyhttps demo --serve`) and recorded terminal demo GIF (`assets/demo.gif`).
- Bundled AI coding agent skill (`skills/whyhttps/SKILL.md`).

## Non-Goals

- Load testing or HTTP benchmarking.
- Replacing `curl` as a general-purpose HTTP client.
- Vulnerability scanning or cipher-enumeration auditing.

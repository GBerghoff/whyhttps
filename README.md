<img src="assets/logo.png" alt="whyhttps" width="108" />

# whyhttps

Diagnose why an HTTPS or HTTP endpoint is failing, stalling, or working in a browser while failing in `curl`, Go, or Node.

One command checks local overrides, DNS and Happy-Eyeballs IPv4/IPv6 reachability, HTTP/SOCKS5 proxies, STARTTLS handshakes (`smtp://`, `imap://`, `postgres://`), TLS/X.509 chain presentation, corporate MITM inspection proxies, opt-in OCSP/CRL revocation, HTTP redirects, `Alt-Svc: h3` / `--http3` QUIC checks, timing waterfalls, and CORS preflight rules.

![whyhttps demo](assets/demo.gif)

## Quick demo

Try `whyhttps` offline with no Docker or external network required:

```bash
# Run all 9 live loopback scenarios + comparison
whyhttps demo

# Interactive TUI across all demo scenarios (cycle with '[' and ']')
whyhttps demo --tui

# Keep demo endpoints running until Ctrl+C for testing from another terminal
whyhttps demo --serve
```

## Example

```text
$ whyhttps https://badchain.internal
whyhttps  https://badchain.internal  [FAIL exit=5]

DIAGNOSIS
  cause            Server omitted the intermediate CA certificate (CN=Demo Intermediate).
                   Browsers work because they fetch the AIA URL (http://pki.internal/int.crt),
                   but curl, Go, and Node fail.
  code             missing_intermediate
  fix              Serve the full certificate chain (leaf + intermediate) on the server
                   instead of only the leaf certificate.

TIMINGS
  dns           4.1 ms  [##......................]
  tcp           8.2 ms  [####....................]
  tls          14.5 ms  [#######.................]
  ttfb         20.0 ms  [##########..............]
  transfer      1.2 ms  [#.......................]
  total        48.0 ms  [########################]
```

Compact verdict (`--short`):

```text
target:  https://badchain.internal
verdict: [FAIL exit=5] (missing_intermediate)
cause:   Server omitted the intermediate CA certificate ...
fix:     Serve the full certificate chain (leaf + intermediate) on the server ...
timings: dns=4.1ms tcp=8.2ms tls=14.5ms ttfb=20.0ms total=48.0ms
```

## Install

```bash
# Homebrew (macOS / Linux)
brew install GBerghoff/tap/whyhttps

# Shell installer (Linux / macOS, SHA256-verified)
curl -fsSL https://raw.githubusercontent.com/GBerghoff/whyhttps/main/install.sh | sh

# Go install
go install github.com/GBerghoff/whyhttps/cmd/whyhttps@latest
```

```powershell
# Windows PowerShell (SHA256-verified)
irm https://raw.githubusercontent.com/GBerghoff/whyhttps/main/install.ps1 | iex
```

From source (`CGO_ENABLED=0`, no runtime dependencies):

```bash
go build -o whyhttps ./cmd/whyhttps
```

Cross-compile:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o whyhttps ./cmd/whyhttps
```

## Common usage

```bash
# Full diagnostic report
whyhttps https://api.example.com

# Bare host or host:port (assumes https://, or http:// for :80)
whyhttps api.example.com:8443

# Compact 5-line verdict
whyhttps https://api.example.com --short

# Deterministic JSON, Markdown, or saved snapshot file
whyhttps https://api.example.com --json
whyhttps https://api.example.com -o report.json
whyhttps https://api.example.com --md

# HTTP/3 (QUIC/UDP) reachability alongside TCP HTTPS
whyhttps https://api.example.com --http3

# STARTTLS inspection for SMTP, IMAP, and PostgreSQL
whyhttps postgres://db.example.com:5432
whyhttps smtp://mail.example.com:587
whyhttps mail.internal:143 --starttls auto

# Opt-in OCSP/CRL revocation check
whyhttps https://api.example.com --ocsp

# Explicit HTTP/HTTPS/SOCKS5 proxy
whyhttps https://api.example.com --proxy socks5h://127.0.0.1:1080

# Batch check multiple URLs or from file/stdin
whyhttps https://api.example.com https://auth.example.com --short
whyhttps --input targets.txt --concurrency 5 --md
cat targets.txt | whyhttps --input - --json

# Test browser CORS preflight (OPTIONS)
whyhttps https://api.example.com --origin https://app.example.com \
  --cors-method POST --cors-headers Authorization --cors-credentials

# Mutual TLS (mTLS) or custom internal root CA
whyhttps https://internal.corp --cacert corp-root.pem
whyhttps https://mtls.corp --cert client.pem --key client.key

# Bypass DNS or test SNI virtual hosting
whyhttps https://api.example.com --resolve 127.0.0.1 --sni api.example.com

# Compare two live URLs or saved JSON snapshots across environments
whyhttps https://prod.example.com --compare https://staging.example.com
whyhttps laptop.json --compare ci.json

# Interactive TUI (tabbed stage inspector, live 'r' re-probe)
whyhttps https://api.example.com --tui
whyhttps tui https://prod.example.com --compare https://staging.example.com
```

## GitHub Actions

```yaml
- uses: GBerghoff/whyhttps@v0.3.0
  with:
    targets: |
      https://api.example.com
      https://auth.example.com
    args: "--http3 --ocsp"
```

The action posts a Markdown report to the job summary and sets the `exit-code` output.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Healthy, no warnings |
| `1` | Reachable and verified, with warnings (expiring cert, IPv6 blackhole/fallback, trusted corporate MITM CA, chain order, hosts override) |
| `2` | Invalid arguments, conflicting flags, or invalid target URL |
| `3` | DNS resolution failure (NXDOMAIN, timeout, no records) |
| `4` | TCP or proxy connection failure (refused, timeout, 407/SOCKS5 auth) |
| `5` | TLS or X.509 certificate failure (missing intermediate, mTLS required, expired, revoked, wrong SAN, corporate MITM untrusted, untrusted CA) |
| `6` | HTTP 4xx/5xx error or redirect loop |
| `7` | CORS preflight (`OPTIONS`) failure |

## AI coding agents

AI coding agents can replace multi-step `curl -v`, `openssl s_client`, and `dig` debugging with a single `whyhttps <url> --json` call. Output automatically redacts URL userinfo, sensitive query params, proxy passwords, and `Authorization` / `Cookie` / API key headers.

Add this snippet to `AGENTS.md` or `CLAUDE.md`:

```markdown
## HTTPS and endpoint debugging

Use `whyhttps` instead of chaining `curl -v`, `openssl s_client`, and `dig`:

- Endpoint check: `whyhttps <url> --json`
- CORS preflight: `whyhttps <url> --origin <origin> --cors-method <METHOD> --json`
- Custom CA / mTLS: `whyhttps <url> --cacert <ca.pem> --cert <c.pem> --key <c.key> --json`
- Compare two URLs: `whyhttps <url1> --compare <url2> --json`

Exit codes: 0 healthy, 1 healthy with warnings, 2 bad usage/URL, 3 DNS failure,
4 TCP/proxy failure, 5 TLS/cert failure (including missing intermediate or mTLS),
6 HTTP 4xx/5xx or redirect loop, 7 CORS preflight failure.
```

A full agent skill is bundled at [`skills/whyhttps/SKILL.md`](skills/whyhttps/SKILL.md).

## Docs

- [`ARCHITECTURE.md`](ARCHITECTURE.md): pipeline design and two-layer TLS verification
- [`ROADMAP.md`](ROADMAP.md): v0.3.0 shipped capabilities and non-goals

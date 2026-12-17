![whyhttps](assets/banner.png)

# whyhttps

[![CI](https://github.com/GBerghoff/whyhttps/actions/workflows/ci.yml/badge.svg)](https://github.com/GBerghoff/whyhttps/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/GBerghoff/whyhttps)](https://github.com/GBerghoff/whyhttps/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macos%20%7C%20windows-lightgrey)](https://github.com/GBerghoff/whyhttps/releases)

> "Works in the browser, fails in curl" → "Show me exactly why."

Find out why an HTTPS or HTTP endpoint is failing, stalling, or working in a browser while breaking in `curl`, Go, or Node.

Checks local `hosts` / proxy / CA env vars, DNS, IPv4 vs IPv6 reachability, TLS certificate chains, OCSP/CRL revocation, HTTP redirects, WAF blocks, HTTP/3 (QUIC), STARTTLS, and CORS preflight rules.

![whyhttps demo](assets/demo.gif)

## Install

```bash
# Homebrew (macOS / Linux)
brew install GBerghoff/tap/whyhttps

# Shell script (Linux / macOS; pass INSTALL_DIR=~/.local/bin for rootless installs)
curl -fsSL https://raw.githubusercontent.com/GBerghoff/whyhttps/main/install.sh | sh

# Go
go install github.com/GBerghoff/whyhttps/cmd/whyhttps@latest
```

```powershell
# Windows PowerShell
irm https://raw.githubusercontent.com/GBerghoff/whyhttps/main/install.ps1 | iex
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
                   instead of only the leaf certificate. Missing intermediate AIA: http://pki.internal/int.crt

TIMINGS
  dns           4.1 ms  [##......................]
  tcp           8.2 ms  [####....................]
  tls          14.5 ms  [#######.................]
  ttfb         20.0 ms  [##########..............]
  transfer      1.2 ms  [#.......................]
  total        48.0 ms  [########################]

STAGES
  [OK]   dns   10.0.1.12 (4.1 ms)
  [OK]   tcp   connected 10.0.1.12 ipv4 (8.2 ms)
  [FAIL] tls   TLS 1.3 | badchain.internal | issuer=CN=Demo Intermediate | verified=false
               chain finding [missing_intermediate]: stops at leaf; AIA http://pki.internal/int.crt
  [OK]   http  200 OK (HTTP/2.0) | probed backend after TLS verification failure
```

## Usage

```bash
whyhttps api.example.com                        # bare host defaults to https://
whyhttps https://api.example.com --short        # compact 4-6 line summary
whyhttps https://api.example.com --json         # JSON to stdout (-o file.json to save)
whyhttps https://api.example.com --md           # Markdown report for issues / PRs
whyhttps https://api.example.com --tui          # interactive terminal UI

# TLS, revocation, HTTP/3, and STARTTLS
whyhttps https://internal.corp --cacert ca.pem
whyhttps https://mtls.corp --cert client.pem --key client.key
whyhttps https://api.example.com --ocsp --http3
whyhttps postgres://db.example.com:5432         # also postgresql://, smtp://, and imap://

# Custom method, headers, and CORS preflight check
whyhttps https://api.example.com/v1/graphql -X POST -H "Authorization: Bearer $TOKEN"
whyhttps https://api.example.com/v1/graphql --origin https://app.example.com --cors-method POST --cors-headers "Authorization, Content-Type"

# Compare two live endpoints or saved JSON reports
whyhttps https://prod.example.com --compare https://staging.example.com
whyhttps laptop.json --compare ci.json

# Batch mode
whyhttps --input targets.txt --concurrency 5 --short
```

Run `whyhttps --help` for all flags (`--proxy`, `--resolve`, `--sni`, `-4`/`-6`, `-H`, etc.).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Healthy, no warnings |
| `1` | Reachable with warnings (expiring cert, IPv6 blackhole, unreachable `--http3`, corporate MITM CA, chain order, hosts override) |
| `2` | Bad flags or invalid target |
| `3` | DNS lookup failed |
| `4` | TCP or proxy connection failed |
| `5` | TLS or certificate check failed |
| `6` | HTTP 4xx/5xx or redirect loop |
| `7` | CORS preflight failed |

## GitHub Actions

```yaml
- uses: GBerghoff/whyhttps@v0.1.2
  with:
    targets: |
      https://api.example.com
      https://auth.example.com
    args: "--http3 --ocsp"
    fail-on-warn: "true"
```

Writes a Markdown report to the job summary and exposes `exit-code`, `verdict` (`ok`/`warn`/`fail`), and `summary-file` (plus optional `compare` input).

## AI agents

```bash
npx skills add GBerghoff/whyhttps
```

Use `whyhttps <url> --short` (~65 tokens) for quick diagnosis or `--json` for full stage details instead of chaining `curl -v`, `openssl s_client`, and `dig`. Credentials in URLs, proxy variables, and `Authorization` / `Cookie` / API key headers are redacted automatically. Skill source: [`skills/whyhttps/SKILL.md`](skills/whyhttps/SKILL.md).

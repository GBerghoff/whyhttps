---
name: whyhttps
description: Diagnoses HTTPS/HTTP endpoint failures, slow connections, TLS chain bugs (missing intermediates, SAN mismatch, expired/revoked certs, mTLS, corporate MITM), WAF blocks, redirect loops, and CORS preflight failures with whyhttps. Use instead of chaining curl -v, openssl s_client, and dig.
license: MIT
---

# whyhttps

`whyhttps` checks why an HTTP, HTTPS, HTTP/3, or STARTTLS endpoint is failing or slow. Read-only; does not modify trust stores or server state, and sends no request bodies (there is no `-d`/`--data` or `-k`/`--insecure` flag; `whyhttps` automatically inspects the backend even when TLS verification fails).

## Usage rules

1. Check `whyhttps --version` first. If not installed, ask before installing via:
   - macOS / Linux (Homebrew): `brew install GBerghoff/tap/whyhttps`
   - Linux / macOS (rootless shell): `curl -fsSL https://raw.githubusercontent.com/GBerghoff/whyhttps/main/install.sh | INSTALL_DIR="$HOME/.local/bin" sh`
   - Windows PowerShell: `irm https://raw.githubusercontent.com/GBerghoff/whyhttps/main/install.ps1 | iex`
   - Go (`1.26+`): `go install github.com/GBerghoff/whyhttps/cmd/whyhttps@latest`
2. Start with `--short --no-color` (~65 tokens) for a fast root-cause check; switch to `--json` only when you need full certificate chains, redirect hops, response headers, or 4xx/5xx error body previews (`stages.http.response_preview`). Do not pass `--tui`.

## Common commands

| Case | Command |
|---|---|
| Quick root-cause check (default) | `whyhttps https://api.example.com --short --no-color` |
| Full stage & chain details | `whyhttps https://api.example.com --json` |
| Custom method & auth headers | `whyhttps https://api.example.com/v1/hook -X POST -H "Authorization: Bearer $TOKEN" --short --no-color` |
| CORS preflight (JSON POST + auth/cookies) | `whyhttps https://api.example.com/v1/graphql --origin https://app.example.com --cors-method POST --cors-headers "Authorization, Content-Type" --short --no-color` (add `-H "Cookie: sid=1"` to require `Access-Control-Allow-Credentials: true`) |
| HTTP/3 (QUIC/UDP) & OCSP/CRL revocation | `whyhttps https://api.example.com --http3 --ocsp --json` |
| STARTTLS (Postgres, SMTP, IMAP) | `whyhttps postgres://db.example.com:5432 --short --no-color` (also `postgresql://`, `smtp://`, `imap://`) |
| Custom root CA or mTLS | `whyhttps https://internal.corp --cacert root.pem --cert client.pem --key client.key --short --no-color` |
| Short-lived / mesh certs (skip 30d warn) | `whyhttps https://mesh.internal --warn-days 0 --short --no-color` |
| Explicit proxy / bypass env proxy | `whyhttps https://api.example.com --proxy socks5h://127.0.0.1:1080 --short --no-color` (or `--no-proxy`) |
| Override DNS IP or probe IP with SNI/Host | `whyhttps https://api.example.com --resolve 10.0.1.5 --short --no-color` (not `host:port:ip`); for raw IP targets pass `whyhttps https://10.0.1.5:8443 --sni api.example.com -H "Host: api.example.com"` |
| Compare two URLs or saved JSON snapshots | `whyhttps https://prod.example.com --compare https://staging.example.com --short --no-color` |
| Save snapshot / batch check | `whyhttps https://api.example.com -o ci.json --short --no-color` / `whyhttps --input targets.txt --short --no-color` |

## Exit codes

- `0`: Healthy, no warnings
- `1`: Reachable over primary transport with warnings (`warnings[]` — includes expiring cert, IPv6 blackhole, unreachable `--http3`, `post_redirect_to_get`, corporate MITM CA, chain order, hosts override)
- `2`: Bad flags, invalid target URL, or unreadable snapshot file
- `3`: DNS failure (`stages.dns.error_kind`)
- `4`: TCP or proxy failure (`stages.tcp.error_kind`)
- `5`: TLS or certificate failure (`stages.tls.error_kind`, e.g. `missing_intermediate`, `mtls_required`, `cert_expired`, `cert_not_yet_valid`, `cert_revoked`, `self_signed_cert`, `corporate_mitm_untrusted`, `hostname_mismatch`, `untrusted_ca`, `tls_not_https`)
- `6`: HTTP 4xx/5xx (`stages.http.response_preview` has truncated body), WAF/bot challenge (`waf_blocked`), or redirect failure/loop
- `7`: CORS preflight failure (`stages.cors.failure_code`)

## `--json` shapes by mode

- **Single target (`whyhttps <url> --json`):** Object `{ schema_version, target, verdict, exit_code, root_cause_code, root_cause, remediation, timings_ms, warnings, stages }`.
- **Compare (`whyhttps <a> --compare <b> --json`):** Object `{ schema_version, exit_code, primary: <Report>, secondary: <Report>, differences: [{ field, primary, secondary, changed }] }`.
- **Batch (`whyhttps <u1> <u2> --json` or `--input`):** Array `[ <Report>, ... ]`.

URL userinfo, sensitive query tokens, proxy passwords, and auth/cookie/API-key headers are redacted as `[REDACTED]` across all fields (including `target.raw`).

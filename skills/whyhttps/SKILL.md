---
name: whyhttps
description: Diagnoses HTTPS/HTTP endpoint failures, slow connections, TLS chain bugs (missing intermediates, SAN mismatch, expired/revoked certs, mTLS, corporate MITM), redirect loops, and CORS preflight failures with whyhttps. Use instead of chaining curl -v, openssl s_client, and dig.
license: MIT
---

# whyhttps

`whyhttps` checks why an HTTP, HTTPS, HTTP/3, or STARTTLS endpoint is failing or slow. Read-only; does not modify trust stores or server state.

## Usage rules

Check `whyhttps --version` first. If not installed, ask before running `go install github.com/GBerghoff/whyhttps/cmd/whyhttps@latest`.

Start with `--short` (~65 tokens) for a fast root-cause check; switch to `--json` only when you need full certificate chains, redirect hops, or response headers. Do not pass `--tui` or run `whyhttps tui`.

## Common commands

| Case | Command |
|---|---|
| Quick root-cause check (default) | `whyhttps https://api.example.com --short` |
| Full stage & chain details | `whyhttps https://api.example.com --json` |
| HTTP/3 (QUIC/UDP) | `whyhttps https://api.example.com --http3 --json` |
| STARTTLS (Postgres, SMTP, IMAP) | `whyhttps postgres://db.example.com:5432 --json` |
| Revocation check (OCSP / CRL) | `whyhttps https://api.example.com --ocsp --json` |
| CORS preflight | `whyhttps https://api.example.com --origin https://app.example.com --cors-method POST --cors-headers Authorization --cors-credentials --json` |
| Custom root CA or mTLS | `whyhttps https://internal.corp --cacert root.pem --cert client.pem --key client.key --json` |
| Explicit proxy / bypass env proxy | `whyhttps https://api.example.com --proxy socks5h://127.0.0.1:1080 --json` (or `--no-proxy`) |
| Override DNS / SNI | `whyhttps https://api.example.com --resolve 10.0.1.5 --sni api.example.com --json` |
| Compare two URLs or saved JSON files | `whyhttps https://prod.example.com --compare https://staging.example.com --json` |
| Save snapshot / batch check | `whyhttps https://api.example.com -o ci.json` / `whyhttps --input targets.txt --json` |

## Exit codes

- `0`: Healthy
- `1`: Healthy with warnings (`warnings[]`)
- `2`: Bad flags or target URL
- `3`: DNS failure (`stages.dns.error_kind`)
- `4`: TCP or proxy failure (`stages.tcp.error_kind`)
- `5`: TLS or certificate failure (`stages.tls.error_kind`, e.g. `missing_intermediate`, `mtls_required`, `cert_expired`, `cert_revoked`, `corporate_mitm_untrusted`, `hostname_mismatch`, `untrusted_ca`)
- `6`: HTTP 4xx/5xx, WAF/bot challenge (`waf_blocked`), or redirect loop (`stages.http`)
- `7`: CORS preflight failure (`stages.cors.failure_code`)

## JSON fields

Check `verdict`, `exit_code`, `root_cause_code`, `root_cause`, `remediation`, `timings_ms`, `warnings`, and `stages` (`env`, `dns`, `tcp`, `tls`, `http`, `http3`, `cors`). URL userinfo, proxy passwords, and sensitive headers (`Authorization`, `Cookie`, `X-API-Key`) are redacted as `[REDACTED]`.

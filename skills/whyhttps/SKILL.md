---
name: whyhttps
description: Diagnoses HTTPS/HTTP endpoint failures, slow connections, TLS chain defects (missing intermediates, SAN mismatch, expired certs, mTLS), redirect loops, and CORS preflight failures using the whyhttps CLI. Use instead of chaining curl -v, openssl s_client, and dig.
license: MIT
---

# whyhttps

`whyhttps` answers why an HTTP or HTTPS endpoint is failing, stalling, or working in a browser while failing in code or CLI tools. It is read-only and never modifies system trust stores or server state.

Use `whyhttps <url> --json` instead of chaining `curl -v`, `openssl s_client`, and `dig`.

## Before you start

Verify `whyhttps` is on `PATH` with `whyhttps --version`. If missing, tell the user and ask before installing:

- From source: `go install github.com/GBerghoff/whyhttps/cmd/whyhttps@latest`

Always pass `--json` (or `--short`) when running from an agent. Do not run `--tui` or `whyhttps tui`, which require an interactive terminal.

## Pick the command

| Situation | Command |
|---|---|
| General failure or slow connection | `whyhttps https://api.example.com --json` |
| Quick 5-line summary | `whyhttps https://api.example.com --short` |
| Markdown report for PR/issue | `whyhttps https://api.example.com --md` |
| HTTP/3 (QUIC/UDP) check | `whyhttps https://api.example.com --http3 --json` |
| STARTTLS (Postgres, SMTP, IMAP) | `whyhttps postgres://db.example.com:5432 --json` |
| Save snapshot / compare envs | `whyhttps https://api.example.com -o ci.json && whyhttps laptop.json --compare ci.json --json` |
| Certificate revocation check | `whyhttps https://api.example.com --ocsp --json` |
| Explicit HTTP or SOCKS5 proxy | `whyhttps https://api.example.com --proxy socks5h://127.0.0.1:1080 --json` |
| Batch check from file or stdin | `whyhttps --input targets.txt --concurrency 5 --json` |
| Offline demo showcase | `whyhttps demo --json` |
| Browser CORS preflight failure | `whyhttps https://api.example.com --origin https://app.example.com --cors-method POST --cors-headers Authorization --cors-credentials --json` |
| Custom internal root CA | `whyhttps https://internal.corp --cacert /path/to/root.pem --json` |
| Mutual TLS (mTLS) endpoint | `whyhttps https://mtls.internal --cert client.pem --key client.key --json` |
| Bypass DNS or test virtual host | `whyhttps https://api.example.com --resolve 10.0.1.5 --sni api.example.com --json` |
| Compare two environments | `whyhttps https://prod.example.com --compare https://staging.example.com --json` |
| Ignore shell proxy vars | `whyhttps https://api.example.com --no-proxy --json` |

## Exit codes

Check the exit code first:

| Code | Meaning | Action |
|---|---|---|
| `0` | Healthy, no warnings | Endpoint works as expected |
| `1` | Healthy with warnings | Report warnings (expiring cert, IPv6 blackhole, trusted corporate MITM CA, redundant root, hosts override, HTTPS downgrade) |
| `2` | Invalid arguments or URL | Fix flags or target URL |
| `3` | DNS failure | Check `stages.dns.error_kind` (`dns_nxdomain`, `dns_timeout`, `dns_no_records`) |
| `4` | TCP or proxy failure | Check `stages.tcp.error_kind` (`tcp_refused`, `tcp_timeout`, `proxy_auth_required`) |
| `5` | TLS or X.509 failure | Check `stages.tls.error_kind` (`missing_intermediate`, `mtls_required`, `cert_expired`, `cert_revoked`, `corporate_mitm_untrusted`, `hostname_mismatch`, `self_signed_cert`, `untrusted_ca`, `tls_not_https`) |
| `6` | HTTP 4xx/5xx or redirect error | Check `stages.http.status_code` and `stages.http.hops` (`redirect_loop`, `http_status_error`) |
| `7` | CORS preflight failure | Check `stages.cors.failure_code` (`cors_missing_acao`, `cors_wildcard_with_credentials`, `cors_origin_mismatch`, `cors_method_not_allowed`, `cors_header_not_allowed`) |

## Key JSON fields

- `verdict` (`ok`, `warn`, `fail`), `exit_code`, `root_cause_code`
- `root_cause`: plain-English explanation of the failure
- `remediation`: concrete fix
- `timings_ms`: `dns`, `tcp`, `tls`, `ttfb`, `transfer`, `total`
- `warnings`: array of `{code, stage, message}`
- `stages`: `env`, `dns`, `tcp`, `tls`, `http`, `cors`

Note: credentials in URLs, proxy variables, and sensitive headers (`Authorization`, `Cookie`, `X-API-Key`) are redacted as `[REDACTED]`.

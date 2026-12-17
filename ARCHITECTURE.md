# Architecture

`whyhttps` runs a single connection pass through local environment checks, DNS/TCP, TLS, HTTP, and optional CORS preflight, then reports the earliest failure and how to fix it.

## Layout

```
cmd/whyhttps/       CLI flags, batch runner, demo subcommand, exit codes
internal/
  target/           URL, host:port, IPv4/IPv6, and STARTTLS parsing
  redact/           Credential scrubbing for URLs, proxies, and headers
  diag/             Report types, failure classification, snapshot load/save, diffing
  probe/            Env, DNS/TCP/proxy, STARTTLS, TLS/OCSP/CRL, HTTP, HTTP/3, CORS
  demo/             In-memory ECDSA PKI + 9 local loopback failure servers
  render/           Terminal, --short, --md, and --json formatters
  tui/              Bubble Tea v2 inspector
  ui/               Lipgloss v2 palette and NO_COLOR detection
```

## Notes

### Two-step TLS check

Running a plain `net/http` request hides handshake details when verification fails, and relying on the OS verifier alone misses the classic "works in Chrome, breaks in `curl`/Go/Node" bug because macOS and Windows fetch missing intermediates over AIA (`IssuingCertificateURL`).

`internal/probe` avoids both:

1. **Connection reuse**: `dns.go` dials IPv4 and IPv6 in parallel (flagging IPv6 blackholes if AAAA stalls while A succeeds) and hands the winning `net.Conn` to `tls.go`. After TLS completes, `http.go` reuses that `*tls.Conn` for the first HTTP hop. If a server or middlebox resets a post-quantum `X25519MLKEM768` ClientHello, `tls.go` retries once with classical curves.
2. **Wire-order inspection before OS trust**: `tls.go` handshakes with `InsecureSkipVerify: true` to record the exact `PeerCertificates` sent on the wire, negotiated cipher/ALPN, `CertificateRequest` frames (for TLS 1.2/1.3 mTLS), and known corporate TLS inspection CAs (`corpmitm.go`). `certchain.go` checks the raw chain offline for missing intermediates, wrong ordering, and redundant roots before running `x509.Certificate.Verify` against the system pool (plus `--cacert` or `SSL_CERT_FILE`).

### Proxy lookup without global cache

Go's `http.ProxyFromEnvironment` caches env vars behind a `sync.Once`. `internal/probe/proxy.go` evaluates `--proxy`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY` directly against an injected lookup function so tests and callers don't share global state.

### Redaction and tests

`internal/redact` strips URL userinfo, token-like query params, proxy credentials, and auth/cookie headers before building `diag.Report`, so none of the output formats or snapshots leak secrets.

Tests run entirely on `127.0.0.1` using an in-memory P-256 PKI (`testpki_test.go`) and injected DNS/env/clock hooks, with no external network calls.

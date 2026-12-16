# Architecture

## Overview

`whyhttps` answers one question in a single pass: why is an HTTPS/HTTP endpoint failing, stalling, or working in a browser while failing in code or CLI tools?

Requests move through a linear diagnostic pipeline where each stage records timings, raw observations, warnings, and classified errors before synthesizing a single root cause and fix:

```
Target Parse -> Env/Hosts/Proxy -> DNS & Happy-Eyeballs TCP -> TLS & X.509 Chain -> HTTP & Redirects -> CORS Preflight -> Causal Synthesis
```

## Directory Structure

```
whyhttps/
|   |-- cmd/whyhttps/          # Cobra CLI entry point, demo command, flags, TTY guard, exit codes
|-- internal/
|   |-- target/            # URL, bare host, IPv4, and bracketed/bare IPv6 normalization
|   |-- redact/            # Credential redaction for URLs, proxy strings, and HTTP headers
|   |-- diag/              # Report schema, batch aggregation, semantic exit codes, causal synthesis, comparison
|   |-- probe/             # Stage probes: env/hosts/proxy, DNS/TCP/SOCKS5, TLS/chain/OCSP, HTTP, CORS, batch
|   |-- demo/              # Ephemeral loopback ECDSA PKI + 8 live failure scenarios
|   |-- ui/                # Lipgloss v2 theme and NO_COLOR / non-TTY support
|   |-- render/            # CLI waterfall, --short, --md, and --json serializers
|   `-- tui/               # Bubble Tea v2 interactive inspector, comparator, and demo scenario cycler
`-- skills/whyhttps/       # Agent Skill instructions for AI coding agents
```

## Key Design Decisions

### Two-Layer TLS Inspection

Checking TLS strictly with `net/http` hides why a handshake failed, and trusting the OS verifier alone misses the common "works in Chrome, breaks in `curl`/Go/Node" bug because macOS and Windows CryptoAPI chase AIA `IssuingCertificateURL` endpoints during verification.

To avoid both traps, `internal/probe` splits TLS inspection into two steps:

1. **Diagnostic Handshake (`InsecureSkipVerify: true`)**: Captures the exact wire-order `PeerCertificates` slice, negotiated TLS version, cipher suite, ALPN, and stapled OCSP state even when verification fails. A `GetClientCertificate` callback observes whether the server requests a client certificate (`CertificateRequest`) and records acceptable CA DNs before any TLS 1.2 or TLS 1.3 post-handshake mTLS rejection occurs.
2. **Structural Chain & Strict Verification**: `AnalyzePresentation` inspects the wire-order certificates offline without OS network chasing to detect missing intermediates (non-CA leaf/chain terminus with AIA URLs), redundant roots, out-of-order chains, duplicates, and unrelated certificates. Strict `x509.Certificate.Verify` then validates expiry, SAN hostname matching, and trust against the system pool (plus `--cacert` or `SSL_CERT_FILE`).

### Pure Proxy & SOCKS5 Evaluation

Go's standard `http.ProxyFromEnvironment` caches environment variables via `sync.Once`. `internal/probe/proxy.go` implements a pure `ResolveProxy` evaluator over an injected lookup function so unit tests and callers changing environment variables get deterministic results without global state. Explicit `--proxy` overrides bypass `NO_PROXY` and support `http://`, `https://`, `socks5://`, and `socks5h://` (via `golang.org/x/net/proxy`).

### Opt-in OCSP & Bounded Batch Concurrency

When `--ocsp` is passed, `internal/probe/ocsp.go` inspects any stapled TLS OCSP response or queries the leaf certificate's `OCSPServer` URL against its issuer certificate via `golang.org/x/crypto/ocsp`. `RunBatch` runs concurrent target probes through a bounded worker pool while preserving input order and reporting the highest exit code.

### Secret Redaction Boundaries

Any userinfo in target or proxy URLs (`https://user:pass@host`, `http://token@proxy:8080`), sensitive query parameters (`token`, `api_key`, `secret`, `sig`, etc.), and sensitive request/response headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, etc.) are scrubbed in `internal/redact` before reaching `diag.Report`, CLI output, TUI views, or `--json`.

### Offline Loopback Testing

Tests never touch the public internet. `internal/probe` accepts injectable `LookupEnv`, `HostsFilePath`, `Resolver`, `DialContext`, `RootCAs`, and `Now` hooks, paired with an in-memory ECDSA P-256 PKI generator and `127.0.0.1` loopback listeners.

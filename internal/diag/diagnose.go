package diag

import (
	"fmt"
	"strings"
)

const defaultWarnDays = 30

// Synthesize picks the earliest failing stage and populates Verdict, ExitCode,
// RootCauseCode, RootCause, Remediation, and Warnings.
func Synthesize(r *Report) {
	if r == nil {
		return
	}
	if r.SchemaVersion == "" {
		r.SchemaVersion = SchemaVersion
	}
	if r.Warnings == nil {
		r.Warnings = []Warning{}
	}
	if r.ExitCode == ExitUsage {
		r.Verdict = VerdictFail
		if r.RootCauseCode == "" {
			r.RootCauseCode = "invalid_input"
		}
		return
	}

	warnDays := r.WarnDays
	if warnDays <= 0 {
		warnDays = defaultWarnDays
	}

	collectEnvWarnings(r)
	collectDNSWarnings(r)
	collectTCPWarnings(r)
	collectTLSWarnings(r, warnDays)
	collectHTTPWarnings(r)
	collectCORSWarnings(r)
	collectHTTP3Warnings(r)

	// Check stages in connection order: DNS -> TCP -> TLS -> HTTP -> CORS.
	if r.Stages.DNS != nil && r.Stages.DNS.Status == StatusFail {
		applyDNSFailure(r)
		return
	}
	if r.Stages.TCP != nil && r.Stages.TCP.Status == StatusFail {
		applyTCPFailure(r)
		return
	}
	if r.Stages.TLS != nil && r.Stages.TLS.Status == StatusFail {
		applyTLSFailure(r)
		return
	}
	corsFailed := r.Stages.CORS != nil && r.Stages.CORS.Enabled && r.Stages.CORS.Status == StatusFail
	httpFailed := r.Stages.HTTP != nil && r.Stages.HTTP.Status == StatusFail
	if corsFailed && httpFailed && r.Stages.HTTP.ErrorKind == "http_status_error" &&
		r.Stages.HTTP.StatusCode >= 400 && r.Stages.HTTP.StatusCode < 500 {
		// Unauthenticated/bodyless HTTP probes on POST/GraphQL APIs often return 400/401/405;
		// report the explicitly requested CORS preflight failure instead of masking it.
		applyCORSFailure(r)
		return
	}
	if httpFailed {
		applyHTTPFailure(r)
		return
	}
	if corsFailed {
		applyCORSFailure(r)
		return
	}

	if len(r.Warnings) > 0 {
		r.Verdict = VerdictWarn
		r.ExitCode = ExitWarn
		r.RootCauseCode = r.Warnings[0].Code
		r.RootCause = fmt.Sprintf("Endpoint is reachable, with %d warning(s): %s", len(r.Warnings), r.Warnings[0].Message)
		r.Remediation = warnRemediation(r.Warnings[0].Code, r)
		return
	}

	r.Verdict = VerdictOK
	r.ExitCode = ExitOK
	r.RootCauseCode = "healthy"
	r.RootCause = healthySummary(r)
	r.Remediation = "None required."
}

func healthySummary(r *Report) string {
	var parts []string
	if r.Stages.TLS != nil && !r.Stages.TLS.Skipped && r.Stages.TLS.Version != "" {
		if r.Stages.TLS.StartTLSProtocol != "" {
			parts = append(parts, fmt.Sprintf("STARTTLS (%s)", r.Stages.TLS.StartTLSProtocol))
		}
		alpn := r.Stages.TLS.ALPN
		if alpn == "" && r.Stages.TLS.StartTLSProtocol == "" {
			alpn = "http/1.1"
		}
		if alpn != "" {
			parts = append(parts, fmt.Sprintf("%s (%s)", r.Stages.TLS.Version, alpn))
		} else {
			parts = append(parts, r.Stages.TLS.Version)
		}
	}
	if r.Stages.HTTP != nil && r.Stages.HTTP.StatusCode > 0 {
		h := r.Stages.HTTP
		if len(h.Hops) == 0 && h.StatusCode >= 300 && h.StatusCode < 400 && h.Headers["Location"] != "" {
			parts = append(parts, fmt.Sprintf("HTTP %d (-> %s)", h.StatusCode, h.Headers["Location"]))
		} else {
			parts = append(parts, fmt.Sprintf("HTTP %d", h.StatusCode))
		}
	}
	if r.Stages.CORS != nil && r.Stages.CORS.Enabled && r.Stages.CORS.Passed {
		parts = append(parts, "CORS preflight allowed")
	}
	if r.Stages.HTTP3 != nil && r.Stages.HTTP3.Enabled && !r.Stages.HTTP3.Skipped && r.Stages.HTTP3.Status == StatusOK {
		alpn := r.Stages.HTTP3.ALPN
		if alpn == "" {
			alpn = "h3"
		}
		parts = append(parts, fmt.Sprintf("HTTP/3 (%s)", alpn))
	}
	if len(parts) == 0 {
		return "Endpoint responded normally."
	}
	return "Endpoint is healthy: " + strings.Join(parts, ", ") + "."
}

func collectEnvWarnings(r *Report) {
	env := r.Stages.Env
	if env == nil {
		return
	}
	for _, m := range env.HostsMatches {
		if !isLocalHostname(m.Host) {
			r.Warnings = append(r.Warnings, Warning{
				Code:    "hosts_override",
				Stage:   "env",
				Message: fmt.Sprintf("Local hosts file (%s:%d) overrides %s -> %s", env.HostsFile, m.Line, m.Host, m.IP),
			})
		}
	}
	if env.SSLCertFile != "" && !env.SSLCertFileExists {
		r.Warnings = append(r.Warnings, Warning{
			Code:    "missing_ssl_cert_file",
			Stage:   "env",
			Message: fmt.Sprintf("SSL_CERT_FILE points to a missing path: %s", env.SSLCertFile),
		})
	}
	if env.SSLCertDir != "" && !env.SSLCertDirExists {
		r.Warnings = append(r.Warnings, Warning{
			Code:    "missing_ssl_cert_dir",
			Stage:   "env",
			Message: fmt.Sprintf("SSL_CERT_DIR points to a missing directory: %s", env.SSLCertDir),
		})
	}
	if len(env.OtherCAEnvVars) > 0 && env.SSLCertFile == "" {
		names := sortedMapKeys(env.OtherCAEnvVars)
		r.Warnings = append(r.Warnings, Warning{
			Code:    "runtime_ca_env_mismatch",
			Stage:   "env",
			Message: fmt.Sprintf("Custom CA environment variable set (%s) without SSL_CERT_FILE; other runtimes or CLI tools may use different trust roots.", strings.Join(names, ", ")),
		})
	}
}

func collectDNSWarnings(r *Report) {
	dns := r.Stages.DNS
	if dns == nil || dns.Status == StatusFail || dns.Skipped {
		return
	}
	if isLocalHostname(r.Target.Host) || r.Target.IsIP {
		return
	}
	hasHostsOverride := r.Stages.Env != nil && len(r.Stages.Env.HostsMatches) > 0
	if hasHostsOverride {
		return
	}
	for _, h := range dns.Hints {
		if strings.Contains(h, "loopback") || strings.Contains(h, "link-local") {
			r.Warnings = append(r.Warnings, Warning{
				Code:    "dns_local_address",
				Stage:   "dns",
				Message: fmt.Sprintf("Hostname %s resolved to a non-public address (%s).", r.Target.Host, h),
			})
			break
		}
	}
}

func collectTCPWarnings(r *Report) {
	tcp := r.Stages.TCP
	if tcp == nil || tcp.Status == StatusFail {
		return
	}
	if tcp.IPv6Blackhole {
		ip6 := ""
		if tcp.IPv6 != nil {
			ip6 = tcp.IPv6.IP
		}
		r.Warnings = append(r.Warnings, Warning{
			Code:    "ipv6_blackhole",
			Stage:   "tcp",
			Message: fmt.Sprintf("DNS returned AAAA record (%s), but IPv6 TCP failed while IPv4 succeeded; dual-stack clients may stall before falling back.", ip6),
		})
		return
	}
	if tcp.IPv6Fallback {
		r.Warnings = append(r.Warnings, Warning{
			Code:    "ipv6_fallback",
			Stage:   "tcp",
			Message: "IPv6 connection lagged or failed; connection fell back to IPv4.",
		})
	}
}

func collectTLSWarnings(r *Report, warnDays int) {
	tls := r.Stages.TLS
	if tls == nil || tls.Skipped || tls.Status == StatusFail {
		return
	}
	if tls.Version == "TLS 1.0" || tls.Version == "TLS 1.1" {
		r.Warnings = append(r.Warnings, Warning{
			Code:    "tls_deprecated_version",
			Stage:   "tls",
			Message: fmt.Sprintf("Server negotiated deprecated %s; modern clients require TLS 1.2 or TLS 1.3.", tls.Version),
		})
	}
	if tls.PQFallback {
		r.Warnings = append(r.Warnings, Warning{
			Code:    "tls_pq_intolerance",
			Stage:   "tls",
			Message: "Server or middlebox reset post-quantum TLS ClientHello (X25519MLKEM768) and only succeeded after falling back to classical curves.",
		})
	}
	if tls.CorporateMITM != nil && tls.CorporateMITM.Detected && tls.CorporateMITM.Trusted {
		r.Warnings = append(r.Warnings, Warning{
			Code:    "corporate_mitm_detected",
			Stage:   "tls",
			Message: fmt.Sprintf("Corporate TLS inspection proxy detected (%s: %s). OS/browser trusts this CA, but Node (NODE_EXTRA_CA_CERTS), Python (REQUESTS_CA_BUNDLE), curl/Go (SSL_CERT_FILE), Docker, and WSL may reject it.", tls.CorporateMITM.Vendor, tls.CorporateMITM.Issuer),
		})
	}
	if !r.DisableExpiryWarn && len(tls.Certificates) > 0 {
		leaf := tls.Certificates[0]
		if leaf.DaysRemaining >= 0 && leaf.DaysRemaining <= warnDays {
			r.Warnings = append(r.Warnings, Warning{
				Code:    "cert_expiring_soon",
				Stage:   "tls",
				Message: fmt.Sprintf("Leaf certificate (%s) expires in %d day(s) on %s.", displayCertName(leaf), leaf.DaysRemaining, leaf.NotAfter.UTC().Format("2006-01-02")),
			})
		}
	}
	for _, issue := range tls.PresentationIssues {
		switch issue.Code {
		case "redundant_root":
			r.Warnings = append(r.Warnings, Warning{
				Code:    "redundant_root",
				Stage:   "tls",
				Message: issue.Detail,
			})
		case "out_of_order":
			r.Warnings = append(r.Warnings, Warning{
				Code:    "chain_out_of_order",
				Stage:   "tls",
				Message: issue.Detail,
			})
		case "duplicate":
			r.Warnings = append(r.Warnings, Warning{
				Code:    "duplicate_cert",
				Stage:   "tls",
				Message: issue.Detail,
			})
		case "unrelated":
			r.Warnings = append(r.Warnings, Warning{
				Code:    "unrelated_cert",
				Stage:   "tls",
				Message: issue.Detail,
			})
		}
	}
	if tls.ClientCertRequested && !tls.ClientCertSent {
		r.Warnings = append(r.Warnings, Warning{
			Code:    "mtls_optional_requested",
			Stage:   "tls",
			Message: "Server requested an optional client certificate during TLS handshake.",
		})
	}
	if tls.OCSP != nil {
		switch tls.OCSP.Status {
		case "error":
			r.Warnings = append(r.Warnings, Warning{
				Code:    "ocsp_unreachable",
				Stage:   "tls",
				Message: fmt.Sprintf("OCSP revocation check against %s failed: %s", tls.OCSP.ResponderURL, tls.OCSP.Error),
			})
		case "unknown":
			r.Warnings = append(r.Warnings, Warning{
				Code:    "ocsp_unknown",
				Stage:   "tls",
				Message: fmt.Sprintf("OCSP responder (%s) returned status 'unknown' for this certificate.", tls.OCSP.ResponderURL),
			})
		case "skipped":
			if tls.OCSP.Checked {
				r.Warnings = append(r.Warnings, Warning{
					Code:    "ocsp_issuer_unavailable",
					Stage:   "tls",
					Message: fmt.Sprintf("OCSP check skipped: %s", tls.OCSP.Error),
				})
			}
		}
	}
}

func collectHTTPWarnings(r *Report) {
	h := r.Stages.HTTP
	if h == nil || h.Skipped {
		return
	}
	if h.DowngradedToHTTP {
		r.Warnings = append(r.Warnings, Warning{
			Code:    "https_downgrade",
			Stage:   "http",
			Message: "Redirect chain downgraded from HTTPS to plain HTTP.",
		})
	}
	if h.AuthStrippedOnRedirect {
		r.Warnings = append(r.Warnings, Warning{
			Code:    "auth_stripped_on_redirect",
			Stage:   "http",
			Message: "Redirect crossed origins; standard HTTP clients strip Authorization/Cookie headers across origins.",
		})
	}
	if h.PostRedirectedToGet {
		r.Warnings = append(r.Warnings, Warning{
			Code:    "post_redirect_to_get",
			Stage:   "http",
			Message: "POST request hit a 301/302/303 redirect; standard HTTP clients rewrite POST to GET and drop the request body.",
		})
	}
}

func collectCORSWarnings(r *Report) {
	c := r.Stages.CORS
	if c == nil || !c.Enabled || !c.Passed {
		return
	}
	if c.AllowOrigin != "" && c.AllowOrigin != "*" && !containsHeaderToken(c.Vary, "origin") {
		r.Warnings = append(r.Warnings, Warning{
			Code:    "cors_missing_vary_origin",
			Stage:   "cors",
			Message: "Server echoed a specific Access-Control-Allow-Origin without 'Vary: Origin'; shared caches may serve the wrong origin.",
		})
	}
}

func collectHTTP3Warnings(r *Report) {
	h3 := r.Stages.HTTP3
	if h3 == nil || !h3.Enabled || h3.Skipped || h3.Status != StatusFail {
		return
	}
	tcpFailed := r.Stages.TCP != nil && r.Stages.TCP.Status == StatusFail
	advNote := ""
	if r.Stages.HTTP != nil && r.Stages.HTTP.HTTP3Advertised {
		advNote = " (server advertised Alt-Svc: h3)"
	}
	if h3.UDPBlocked {
		msg := fmt.Sprintf("HTTP/3 over QUIC/UDP failed%s while TCP HTTPS worked; UDP port %s is blocked or unreachable (%s).", advNote, r.Target.Port, h3.Error)
		if tcpFailed {
			msg = fmt.Sprintf("HTTP/3 over QUIC/UDP also failed; UDP port %s is blocked or unreachable (%s).", r.Target.Port, h3.Error)
		}
		r.Warnings = append(r.Warnings, Warning{
			Code:    "http3_udp_blocked",
			Stage:   "http3",
			Message: msg,
		})
		return
	}
	r.Warnings = append(r.Warnings, Warning{
		Code:    "http3_unreachable",
		Stage:   "http3",
		Message: fmt.Sprintf("HTTP/3 probe failed%s: %s", advNote, h3.Error),
	})
}

func applyDNSFailure(r *Report) {
	d := r.Stages.DNS
	r.Verdict = VerdictFail
	r.ExitCode = ExitDNS
	r.RootCauseCode = d.ErrorKind
	if r.RootCauseCode == "" {
		r.RootCauseCode = "dns_error"
	}

	host := d.QueryHost
	if host == "" {
		host = r.Target.Host
	}

	switch r.RootCauseCode {
	case "dns_nxdomain":
		r.RootCause = fmt.Sprintf("DNS lookup failed: %s does not exist (NXDOMAIN).", host)
		r.Remediation = fmt.Sprintf("Verify the hostname spelling, DNS zone records, or VPN/split-DNS search domain for %s.", host)
	case "dns_timeout":
		r.RootCause = fmt.Sprintf("DNS lookup for %s timed out waiting for a nameserver response.", host)
		r.Remediation = "Check local DNS resolver reachability, VPN tunnel state, or increase --timeout."
	case "dns_no_records":
		r.RootCause = fmt.Sprintf("DNS found no usable A/AAAA records for %s (or the local host lacks IPv6/IPv4 connectivity for the requested family).", host)
		r.Remediation = "Check whether the requested IP family (-4/-6) exists in DNS and is enabled on this machine."
	default:
		r.RootCause = fmt.Sprintf("DNS lookup for %s failed: %s", host, d.Error)
		r.Remediation = fmt.Sprintf("Inspect local resolver settings and test with: dig %s", host)
	}
}

func applyTCPFailure(r *Report) {
	tcp := r.Stages.TCP
	r.Verdict = VerdictFail
	r.ExitCode = ExitConnect
	r.RootCauseCode = tcp.ErrorKind
	if r.RootCauseCode == "" {
		r.RootCauseCode = "tcp_connect_failed"
	}

	switch r.RootCauseCode {
	case "proxy_auth_required":
		proxyURL := ""
		if r.Stages.Env != nil {
			proxyURL = r.Stages.Env.ProxyURL
		}
		if tcp.ProxyStatusCode > 0 {
			r.RootCause = fmt.Sprintf("HTTP proxy (%s) rejected tunnel CONNECT with HTTP %d (%s).", proxyURL, tcp.ProxyStatusCode, tcp.ProxyStatus)
		} else {
			r.RootCause = fmt.Sprintf("Proxy (%s) rejected authentication (%s).", proxyURL, tcp.Error)
		}
		r.Remediation = "Provide valid proxy credentials via --proxy or HTTP_PROXY/HTTPS_PROXY/ALL_PROXY, or bypass with NO_PROXY / --no-proxy."
	case "proxy_connect_failed":
		proxyURL := ""
		if r.Stages.Env != nil {
			proxyURL = r.Stages.Env.ProxyURL
		}
		r.RootCause = fmt.Sprintf("Proxy (%s) failed to tunnel to %s:%s (%s).", proxyURL, r.Target.Host, r.Target.Port, tcp.Error)
		r.Remediation = "Verify proxy availability and allowlists, or bypass the proxy with --no-proxy."
	case "proxy_unsupported_scheme":
		proxyURL := ""
		if r.Stages.Env != nil {
			proxyURL = r.Stages.Env.ProxyURL
		}
		r.RootCause = fmt.Sprintf("Unsupported proxy scheme in %s (%s).", proxyURL, tcp.Error)
		r.Remediation = "Use an http://, https://, socks5://, or socks5h:// proxy URL, or pass --no-proxy."
	case "tcp_refused":
		r.RootCause = fmt.Sprintf("TCP connection to %s:%s was actively refused (nothing listening or port blocked).", r.Target.Host, r.Target.Port)
		r.Remediation = fmt.Sprintf("Confirm the service is running and listening on port %s, and check security groups or local firewalls.", r.Target.Port)
	case "tcp_timeout":
		r.RootCause = fmt.Sprintf("TCP connection to %s:%s timed out before completing the 3-way handshake.", r.Target.Host, r.Target.Port)
		r.Remediation = "Check firewall rules, security groups, VPN routing, or packet-dropping middleboxes."
	default:
		r.RootCause = fmt.Sprintf("TCP connection to %s:%s failed: %s", r.Target.Host, r.Target.Port, tcp.Error)
		r.Remediation = "Verify network routing, port reachability, and proxy configuration."
	}

	if r.Stages.HTTP3 != nil && r.Stages.HTTP3.Enabled && r.Stages.HTTP3.Status == StatusOK {
		r.RootCause += fmt.Sprintf(" Note: HTTP/3 over UDP/QUIC succeeded (HTTP %d), so UDP port %s is reachable while TCP is blocked.", r.Stages.HTTP3.StatusCode, r.Target.Port)
		r.Remediation += " Check TCP firewall rules specifically since QUIC/UDP reached the endpoint."
	}
}

func applyTLSFailure(r *Report) {
	tls := r.Stages.TLS
	r.Verdict = VerdictFail
	r.ExitCode = ExitTLS
	r.RootCauseCode = tls.ErrorKind
	if r.RootCauseCode == "" {
		r.RootCauseCode = "tls_error"
	}

	switch r.RootCauseCode {
	case "missing_intermediate":
		aia := findMissingAIAURLs(tls)
		issuer := ""
		if len(tls.Certificates) > 0 {
			issuer = tls.Certificates[0].Issuer
		}
		if len(aia) > 0 {
			r.RootCause = fmt.Sprintf("Server omitted the intermediate CA certificate (%s). Browsers work because they fetch the AIA URL (%s), but curl, Go, and Node fail.", issuer, aia[0])
			r.Remediation = fmt.Sprintf("Serve the full certificate chain (leaf + intermediate) on the server instead of only the leaf certificate. Missing intermediate AIA: %s", aia[0])
		} else {
			r.RootCause = fmt.Sprintf("Server omitted the intermediate CA certificate (%s), so non-browser TLS clients cannot build a trusted path.", issuer)
			r.Remediation = "Configure the server or ingress with fullchain.pem (leaf followed by intermediate CA certificates)."
		}

	case "mtls_required":
		caHint := ""
		if len(tls.AcceptableCAs) > 0 {
			caHint = fmt.Sprintf(" Accepted client CAs: %s.", strings.Join(tls.AcceptableCAs, "; "))
		}
		r.RootCause = "Server requires mutual TLS (mTLS) client certificate authentication, and no matching client certificate was accepted." + caHint
		r.Remediation = "Pass a valid client certificate and key using --cert <client.pem> --key <client.key> (or curl --cert/--key)."

	case "starttls_not_supported":
		proto := strings.ToUpper(firstNonEmptyDiag(tls.StartTLSProtocol, r.Target.StartTLS))
		if proto == "" {
			proto = "STARTTLS"
		}
		if proto == "POSTGRES" {
			r.RootCause = fmt.Sprintf("PostgreSQL server on %s:%s refused TLS upgrade (ssl = off).", r.Target.Host, r.Target.Port)
			r.Remediation = "Enable ssl = on with valid ssl_cert_file and ssl_key_file in postgresql.conf and reload PostgreSQL."
		} else {
			r.RootCause = fmt.Sprintf("%s server on %s:%s does not support or refused STARTTLS upgrade: %s", proto, r.Target.Host, r.Target.Port, tls.Error)
			r.Remediation = fmt.Sprintf("Enable STARTTLS on the %s listener or configure a TLS certificate on the server.", proto)
		}

	case "starttls_failed":
		proto := strings.ToUpper(firstNonEmptyDiag(tls.StartTLSProtocol, r.Target.StartTLS))
		if proto == "" {
			proto = "STARTTLS"
		}
		r.RootCause = fmt.Sprintf("%s STARTTLS negotiation on %s:%s failed: %s", proto, r.Target.Host, r.Target.Port, tls.Error)
		r.Remediation = fmt.Sprintf("Verify port %s speaks plaintext %s before STARTTLS (not implicit TLS).", r.Target.Port, proto)

	case "tls_not_https":
		r.RootCause = fmt.Sprintf("Port %s spoke plain HTTP (or non-TLS data) instead of completing a TLS handshake.", r.Target.Port)
		r.Remediation = fmt.Sprintf("Use http://%s:%s%s, or enable TLS on the server listener.", r.Target.Host, r.Target.Port, r.Target.RawURLPath())

	case "cert_expired":
		var leaf CertInfo
		if len(tls.Certificates) > 0 {
			leaf = tls.Certificates[0]
		}
		r.RootCause = fmt.Sprintf("Server certificate (%s) expired on %s (%d days ago).", displayCertName(leaf), leaf.NotAfter.UTC().Format("2006-01-02"), -leaf.DaysRemaining)
		r.Remediation = "Renew and reload the TLS certificate on the server or load balancer."

	case "cert_revoked":
		var reason, revokedAt, responder string
		source := "OCSP"
		if tls.OCSP != nil {
			if strings.EqualFold(tls.OCSP.Method, "crl") {
				source = "CRL"
			}
			responder = tls.OCSP.ResponderURL
			if tls.OCSP.RevocationReason != "" {
				reason = " (" + tls.OCSP.RevocationReason + ")"
			}
			if tls.OCSP.RevokedAt != nil {
				revokedAt = " on " + tls.OCSP.RevokedAt.UTC().Format("2006-01-02")
			}
		}
		r.RootCause = fmt.Sprintf("Server certificate was revoked according to %s (%s)%s%s.", source, responder, revokedAt, reason)
		r.Remediation = "Replace the revoked certificate with a newly issued certificate and rotate any compromised private keys."

	case "cert_not_yet_valid":
		var leaf CertInfo
		if len(tls.Certificates) > 0 {
			leaf = tls.Certificates[0]
		}
		r.RootCause = fmt.Sprintf("Server certificate (%s) is not valid until %s.", displayCertName(leaf), leaf.NotBefore.UTC().Format("2006-01-02"))
		r.Remediation = "Check system clock skew on both client and server, or deploy a certificate valid for the current date."

	case "hostname_mismatch":
		var sans string
		if len(tls.Certificates) > 0 && len(tls.Certificates[0].SANs) > 0 {
			sans = strings.Join(tls.Certificates[0].SANs, ", ")
		} else {
			sans = "none"
		}
		checkName := tls.ServerName
		if checkName == "" {
			checkName = r.Target.Host
		}
		r.RootCause = fmt.Sprintf("Certificate SANs (%s) do not match requested host %q.", sans, checkName)
		r.Remediation = fmt.Sprintf("Issue a certificate including %q in Subject Alternative Names, or pass --sni if testing virtual hosting.", checkName)

	case "self_signed_cert":
		r.RootCause = "Server presented a self-signed certificate that is not in the system trust store."
		r.Remediation = "Use a publicly trusted or internal PKI certificate, or pass --cacert <root.pem> when testing."

	case "corporate_mitm_untrusted":
		vendor := "corporate TLS proxy"
		issuer := ""
		if tls.CorporateMITM != nil {
			if tls.CorporateMITM.Vendor != "" {
				vendor = tls.CorporateMITM.Vendor
			}
			issuer = tls.CorporateMITM.Issuer
		}
		r.RootCause = fmt.Sprintf("Traffic is intercepted by %s (%s), whose CA certificate is not trusted by this runtime.", vendor, issuer)
		r.Remediation = "Export the corporate proxy root CA PEM and pass --cacert <corp-ca.pem>, or set SSL_CERT_FILE (Go/curl), NODE_EXTRA_CA_CERTS (Node), and REQUESTS_CA_BUNDLE (Python)."

	case "untrusted_ca":
		envHint := extraCAHint(r.Stages.Env)
		r.RootCause = "Certificate chain ends at a root CA that is not trusted by this system's trust store." + envHint
		r.Remediation = "Install the root CA in the OS trust store, set SSL_CERT_FILE, or pass --cacert <root.pem>."

	case "ca_load_failed":
		r.RootCause = fmt.Sprintf("Failed to load custom CA bundle: %s", tls.Error)
		r.Remediation = "Verify the --cacert path exists and contains valid PEM CERTIFICATE blocks."

	case "client_cert_load_failed":
		r.RootCause = fmt.Sprintf("Failed to load mTLS client certificate or key: %s", tls.Error)
		r.Remediation = "Verify --cert and --key point to readable, matching PEM certificate and unencrypted private key files."

	default:
		r.RootCause = fmt.Sprintf("TLS handshake failed: %s", tls.Error)
		r.Remediation = "Verify TLS protocol versions, cipher suites, and SNI configuration on the endpoint."
	}
}

func applyHTTPFailure(r *Report) {
	h := r.Stages.HTTP
	r.Verdict = VerdictFail
	r.ExitCode = ExitHTTP
	r.RootCauseCode = h.ErrorKind
	if r.RootCauseCode == "" {
		r.RootCauseCode = "http_error"
	}

	switch r.RootCauseCode {
	case "redirect_loop":
		r.RootCause = fmt.Sprintf("HTTP redirect loop detected across %d hop(s).", len(h.Hops))
		r.Remediation = "Fix conflicting redirect rules (often HTTP->HTTPS proxy mismatch when X-Forwarded-Proto is missing)."
	case "max_redirects":
		r.RootCause = fmt.Sprintf("Exceeded maximum redirect hops (%d) without reaching a terminal response.", len(h.Hops))
		r.Remediation = "Inspect the redirect chain for misconfigured rules or increase --max-redirects."
	case "plain_http_on_https_port":
		r.RootCause = "Plain HTTP request was sent to an HTTPS TLS listener (HTTP 400)."
		r.Remediation = "Use https:// instead of http:// for this port."
	case "waf_blocked":
		vendor := h.WAFVendor
		if vendor == "" {
			vendor = "WAF"
		}
		r.RootCause = fmt.Sprintf("HTTP %d (%s): request was blocked or challenged by %s bot/WAF protection (often works in a browser while rejecting CLI or SDK clients).", h.StatusCode, h.HTTPStatus, vendor)
		r.Remediation = "Test with a custom User-Agent (-H 'User-Agent: ...'), or allowlist this client/IP and exempt API routes from bot challenges in the WAF."
	case "http_status_error":
		r.RootCause = fmt.Sprintf("HTTP request returned error status %d (%s).", h.StatusCode, h.HTTPStatus)
		r.Remediation = httpStatusRemediation(h.StatusCode)
	default:
		r.RootCause = fmt.Sprintf("HTTP request failed: %s", h.Error)
		r.Remediation = "Check server logs, request method/headers, and --timeout."
	}
}

func applyCORSFailure(r *Report) {
	c := r.Stages.CORS
	r.Verdict = VerdictFail
	r.ExitCode = ExitCORS
	r.RootCauseCode = c.FailureCode
	if r.RootCauseCode == "" {
		r.RootCauseCode = "cors_failed"
	}
	r.RootCause = c.FailureReason

	switch c.FailureCode {
	case "cors_preflight_redirect":
		r.Remediation = "Return HTTP 200 or 204 directly on OPTIONS preflight requests; browsers reject 3xx redirects during CORS preflight."
	case "cors_preflight_status":
		r.Remediation = "Configure the server or reverse proxy to answer OPTIONS preflight requests with HTTP 200/204 instead of an error status."
	case "cors_missing_acao":
		r.Remediation = fmt.Sprintf("Return Access-Control-Allow-Origin: %s (and Vary: Origin) on OPTIONS and actual responses.", c.Origin)
	case "cors_wildcard_with_credentials":
		r.Remediation = fmt.Sprintf("Replace Access-Control-Allow-Origin: * with the explicit origin (%s) and include Vary: Origin when Access-Control-Allow-Credentials is true.", c.Origin)
	case "cors_origin_mismatch":
		r.Remediation = fmt.Sprintf("Update server CORS allowlist to return Access-Control-Allow-Origin: %s (currently %q).", c.Origin, c.AllowOrigin)
	case "cors_missing_acac":
		r.Remediation = "Add Access-Control-Allow-Credentials: true for credentialed cross-origin requests."
	case "cors_method_not_allowed":
		r.Remediation = fmt.Sprintf("Include %s in Access-Control-Allow-Methods on the OPTIONS response.", c.RequestMethod)
	case "cors_header_not_allowed":
		r.Remediation = fmt.Sprintf("Explicitly list %s in Access-Control-Allow-Headers (note: Authorization is not matched by '*').", strings.Join(c.RequestHeaders, ", "))
	default:
		r.Remediation = "Review Access-Control-Allow-* headers returned by the server for OPTIONS preflight requests."
	}
}

func warnRemediation(code string, r *Report) string {
	switch code {
	case "cert_expiring_soon":
		return "Renew and deploy a fresh TLS certificate before expiration."
	case "ipv6_blackhole", "ipv6_fallback":
		return "Fix IPv6 routing/firewall rules for the AAAA record, or remove the broken AAAA record from DNS."
	case "hosts_override":
		hostsFile := "/etc/hosts"
		if r.Stages.Env != nil && r.Stages.Env.HostsFile != "" {
			hostsFile = r.Stages.Env.HostsFile
		}
		return fmt.Sprintf("Remove the override from %s if you intended to test public DNS.", hostsFile)
	case "redundant_root":
		return "Remove the self-signed root CA from the server's certificate bundle (serve leaf + intermediates only)."
	case "chain_out_of_order":
		return "Reorder the server certificate bundle so the leaf certificate comes first, followed by each issuing intermediate."
	case "https_downgrade":
		return "Update redirect targets to use https:// directly instead of downgrading to http://."
	case "auth_stripped_on_redirect":
		return "Point requests directly at the canonical URL so Authorization/Cookie headers are not dropped across redirects."
	case "cors_missing_vary_origin":
		return "Add 'Vary: Origin' when dynamically reflecting Access-Control-Allow-Origin."
	case "missing_ssl_cert_file", "missing_ssl_cert_dir":
		return "Unset or fix SSL_CERT_FILE / SSL_CERT_DIR in your shell environment."
	case "corporate_mitm_detected":
		return "If CLI tools, Node, Python, Docker, or WSL fail on this host, configure NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE, SSL_CERT_FILE, or --cacert with your corporate proxy CA PEM."
	case "tls_pq_intolerance":
		return "Update the server or firewall/TLS middlebox to support ML-KEM (X25519MLKEM768) ClientHello extensions."
	case "http3_udp_blocked":
		return fmt.Sprintf("Allow UDP port %s in firewalls, VPNs, or NAT rules for HTTP/3, or ignore if falling back to TCP HTTPS is expected.", r.Target.Port)
	case "http3_unreachable":
		return "Verify the endpoint supports QUIC/HTTP/3 (ALPN h3) on UDP and presents a valid TLS certificate chain."
	case "post_redirect_to_get":
		return "Point POST requests directly at the destination URL, or change the server redirect status to 307/308 to preserve POST."
	case "dns_local_address":
		return "Verify split-horizon DNS, VPN resolver settings, or /etc/hosts if you expected a public IP address."
	case "runtime_ca_env_mismatch":
		return "Set SSL_CERT_FILE (or pass --cacert) to match your runtime CA variable so all CLI tools and runtimes share the same root bundle."
	case "tls_deprecated_version":
		return "Enable TLS 1.2 and TLS 1.3 on the server and disable TLS 1.0/1.1."
	case "duplicate_cert", "unrelated_cert":
		return "Clean up the server's TLS certificate bundle so it contains only the leaf certificate followed by its issuing intermediate(s)."
	case "mtls_optional_requested":
		return "Pass --cert and --key if the endpoint expects client certificate authentication on protected routes."
	case "ocsp_unreachable", "ocsp_unknown", "ocsp_issuer_unavailable":
		return "Check outbound connectivity to the CA's OCSP/CRL responder, or enable OCSP stapling on the server."
	default:
		return "Inspect stage details with --json for full warning context."
	}
}

func httpStatusRemediation(code int) string {
	switch {
	case code == 401:
		return "Supply valid credentials (Authorization header or client auth) for this endpoint."
	case code == 403:
		return "Check WAF rules, IP allowlists, or authorization permissions on the server."
	case code == 404:
		return "Verify the request URL path and virtual host routing."
	case code >= 500:
		return "Check upstream application health, reverse proxy logs, and backend readiness."
	default:
		return "Inspect the HTTP status code and response headers."
	}
}

func findMissingAIAURLs(tls *TLSStage) []string {
	for _, issue := range tls.PresentationIssues {
		if issue.Code == "missing_intermediate" && len(issue.AIAURLs) > 0 {
			return issue.AIAURLs
		}
	}
	if len(tls.Certificates) > 0 {
		return tls.Certificates[0].AIAIssuingURLs
	}
	return nil
}

func extraCAHint(env *EnvStage) string {
	if env == nil || len(env.OtherCAEnvVars) == 0 {
		return ""
	}
	names := sortedMapKeys(env.OtherCAEnvVars)
	return fmt.Sprintf(" Note: %s is set in your environment, which explains why tools reading that variable succeed while system-store clients fail.", strings.Join(names, ", "))
}

func displayCertName(c CertInfo) string {
	if c.CommonName != "" {
		return c.CommonName
	}
	if c.Subject != "" {
		return c.Subject
	}
	return "certificate"
}

func isLocalHostname(h string) bool {
	lower := strings.ToLower(strings.TrimSuffix(h, "."))
	switch lower {
	case "localhost", "host.docker.internal", "gateway.docker.internal":
		return true
	}
	return strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".local")
}

func containsHeaderToken(val, token string) bool {
	for _, part := range strings.Split(val, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// Small insertion sort to avoid pulling sort for tiny maps.
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

func firstNonEmptyDiag(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// RawURLPath returns the target path portion or "/" for remediation text.
func (t TargetSummary) RawURLPath() string {
	if idx := strings.Index(t.URL, t.Host); idx >= 0 {
		rest := t.URL[idx+len(t.Host):]
		if colonSlash := strings.IndexByte(rest, '/'); colonSlash >= 0 {
			return rest[colonSlash:]
		}
	}
	return "/"
}

package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/target"
)

type tlsProbeSession struct {
	mu                  sync.Mutex
	clientCertRequested bool
	clientCertSent      bool
	acceptableCAs       []string
	config              *tls.Config
	preHandshakedConn   net.Conn
}

func (s *tlsProbeSession) snapshot() (requested bool, sent bool, cas []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	casCopy := append([]string(nil), s.acceptableCAs...)
	return s.clientCertRequested, s.clientCertSent, casCopy
}

func (s *tlsProbeSession) resetClientCertSpy() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientCertRequested = false
	s.clientCertSent = false
	s.acceptableCAs = nil
}

func (s *tlsProbeSession) setPreHandshakedConn(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.preHandshakedConn = c
}

func (s *tlsProbeSession) hasPreHandshakedConn() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.preHandshakedConn != nil
}

func (s *tlsProbeSession) takeConn() net.Conn {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.preHandshakedConn
	s.preHandshakedConn = nil
	return c
}

func (s *tlsProbeSession) Close() {
	if c := s.takeConn(); c != nil {
		_ = c.Close()
	}
}

// RunTLS executes a diagnostic TLS handshake (preserving wire-order certificates),
// runs structural chain presentation analysis, and performs strict X.509 verification.
func RunTLS(ctx context.Context, t *target.Target, tcpTarget *TCPTarget, proxy *ProxyDecision, opts Options) (*diag.TLSStage, *tlsProbeSession) {
	opts = opts.withDefaults()
	if !t.UsesTLS() {
		return &diag.TLSStage{
			Status:     diag.StatusSkip,
			Skipped:    true,
			SkipReason: "target does not use TLS",
		}, nil
	}

	start := time.Now()
	stage := &diag.TLSStage{
		Status:           diag.StatusOK,
		ServerName:       t.SNI,
		StartTLSProtocol: t.StartTLS,
	}

	var clientCert tls.Certificate
	hasClientCert := false
	if opts.ClientCertFile != "" || opts.ClientKeyFile != "" {
		if opts.ClientCertFile == "" || opts.ClientKeyFile == "" {
			stage.Status = diag.StatusFail
			stage.ErrorKind = "client_cert_load_failed"
			stage.Error = "both --cert and --key are required for client authentication"
			stage.DurationMs = elapsedMs(start)
			return stage, nil
		}
		loaded, err := tls.LoadX509KeyPair(opts.ClientCertFile, opts.ClientKeyFile)
		if err != nil {
			stage.Status = diag.StatusFail
			stage.ErrorKind = "client_cert_load_failed"
			stage.Error = fmt.Sprintf("failed to load client cert/key: %v", err)
			stage.DurationMs = elapsedMs(start)
			return stage, nil
		}
		clientCert = loaded
		hasClientCert = true
	}

	rootPool, extraRoots, poolErr := buildRootPool(opts)
	if poolErr != nil {
		stage.Status = diag.StatusFail
		stage.ErrorKind = "ca_load_failed"
		stage.Error = poolErr.Error()
		stage.DurationMs = elapsedMs(start)
		return stage, nil
	}

	session := &tlsProbeSession{}
	nextProtos := []string{"h2", "http/1.1"}
	if t.StartTLS != "" {
		nextProtos = nil
	}
	session.config = &tls.Config{
		ServerName:         t.SNI,
		InsecureSkipVerify: true, //nolint:gosec // Diagnostic probe must inspect untrusted/expired/broken cert chains.
		MinVersion:         tls.VersionTLS10,
		NextProtos:         nextProtos,
		GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			session.mu.Lock()
			defer session.mu.Unlock()
			session.clientCertRequested = true
			session.acceptableCAs = decodeAcceptableCAs(info.AcceptableCAs)
			if hasClientCert {
				session.clientCertSent = true
				return &clientCert, nil
			}
			return &tls.Certificate{}, nil
		},
	}

	dialCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	rawConn := tcpTarget.TakeConn()
	var err error
	if rawConn == nil {
		rawConn, err = dialRawForTarget(dialCtx, tcpTarget, t.HostPort, opts.DialContext)
		if err != nil {
			stage.Status = diag.StatusFail
			stage.ErrorKind, stage.Error = classifyDialError(err)
			stage.DurationMs = elapsedMs(start)
			return stage, nil
		}
	}

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	if t.StartTLS != "" {
		upgraded, banner, stKind, stErr := negotiateStartTLS(dialCtx, rawConn, t.StartTLS)
		if banner != "" {
			stage.StartTLSBanner = banner
		}
		if stErr != nil {
			_ = rawConn.Close()
			stage.Status = diag.StatusFail
			stage.ErrorKind = stKind
			stage.Error = stErr.Error()
			stage.DurationMs = elapsedMs(start)
			return stage, nil
		}
		rawConn = upgraded
	}

	tlsConn := tls.Client(rawConn, session.config)
	handshakeStart := time.Now()
	handshakeErr := tlsConn.HandshakeContext(dialCtx)
	stage.DurationMs = elapsedMs(handshakeStart)

	req, sent, cas := session.snapshot()
	stage.ClientCertRequested = req
	stage.ClientCertSent = sent
	stage.AcceptableCAs = cas

	// If server/middlebox reset the default PQ ClientHello, retry once with classical curves.
	if handshakeErr != nil && shouldRetryClassicalCurves(handshakeErr, req, sent) {
		_ = rawConn.Close()
		retryCtx, retryCancel := context.WithTimeout(ctx, opts.Timeout)
		retryConn, retryDialErr := dialRawForTarget(retryCtx, tcpTarget, t.HostPort, opts.DialContext)
		if retryDialErr == nil && t.StartTLS != "" {
			var stErr error
			retryConn, _, _, stErr = negotiateStartTLS(retryCtx, retryConn, t.StartTLS)
			if stErr != nil {
				_ = retryConn.Close()
				retryDialErr = stErr
			}
		}
		if retryDialErr == nil {
			if deadline, ok := retryCtx.Deadline(); ok {
				_ = retryConn.SetDeadline(deadline)
			}
			classicalCurves := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
			classicalCfg := session.config.Clone()
			classicalCfg.CurvePreferences = classicalCurves
			session.resetClientCertSpy()

			retryTLS := tls.Client(retryConn, classicalCfg)
			retryStart := time.Now()
			retryErr := retryTLS.HandshakeContext(retryCtx)
			retryCancel()

			if retryErr == nil {
				rawConn = retryConn
				tlsConn = retryTLS
				handshakeErr = nil
				stage.DurationMs = elapsedMs(retryStart)
				stage.PQFallback = true
				session.config.CurvePreferences = classicalCurves
				req, sent, cas = session.snapshot()
				stage.ClientCertRequested = req
				stage.ClientCertSent = sent
				stage.AcceptableCAs = cas
			} else {
				_ = retryConn.Close()
			}
		} else {
			retryCancel()
		}
	}

	if handshakeErr != nil {
		_ = rawConn.Close()
		stage.Status = diag.StatusFail
		stage.Error = handshakeErr.Error()
		stage.ErrorKind = classifyTLSHandshakeError(handshakeErr, req, sent)
		return stage, nil
	}

	state := tlsConn.ConnectionState()
	stage.Version = tlsVersionName(state.Version)
	stage.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	stage.ALPN = state.NegotiatedProtocol
	stage.OCSPStapled = len(state.OCSPResponse) > 0

	if len(state.PeerCertificates) == 0 {
		_ = tlsConn.Close()
		stage.Status = diag.StatusFail
		stage.ErrorKind = "tls_no_certificates"
		stage.Error = "server presented no TLS certificates"
		return stage, session
	}

	now := opts.Now()
	stage.Certificates = buildCertInfos(state.PeerCertificates, now)
	stage.PresentationIssues = AnalyzePresentation(state.PeerCertificates)

	verifyTLSChain(t, state.PeerCertificates, rootPool, now, stage)
	if detected, vendor, issuer := DetectCorporateMITM(state.PeerCertificates); detected {
		trusted := stage.Verified
		stage.CorporateMITM = &diag.CorporateMITMInfo{
			Detected: true,
			Vendor:   vendor,
			Issuer:   issuer,
			Trusted:  trusted,
		}
		if !trusted && (stage.ErrorKind == "untrusted_ca" || stage.ErrorKind == "self_signed_cert") {
			stage.ErrorKind = "corporate_mitm_untrusted"
		}
	}
	if opts.CheckOCSP {
		ocspRes := checkOCSP(ctx, state.PeerCertificates, extraRoots, state.OCSPResponse, proxy, opts)
		stage.OCSP = ocspRes
		if ocspRes != nil && ocspRes.Status == "revoked" && stage.Status == diag.StatusOK {
			stage.Status = diag.StatusFail
			stage.Verified = false
			stage.ErrorKind = "cert_revoked"
			source := "OCSP"
			if strings.EqualFold(ocspRes.Method, "crl") {
				source = "CRL"
			}
			stage.Error = fmt.Sprintf("certificate revoked according to %s (%s)", source, ocspRes.ResponderURL)
			_ = tlsConn.Close()
			return stage, session
		}
	}

	// Keep the verified/inspected TLS connection open for RunHTTP to reuse on hop 0.
	_ = tlsConn.SetDeadline(time.Time{})
	session.setPreHandshakedConn(tlsConn)
	return stage, session
}

func shouldRetryClassicalCurves(err error, clientCertRequested, clientCertSent bool) bool {
	if err == nil || (clientCertRequested && !clientCertSent) {
		return false
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "first record does not look like a tls handshake") ||
		strings.Contains(lower, "certificate required") ||
		strings.Contains(lower, "bad certificate") {
		return false
	}
	return strings.Contains(lower, "reset") ||
		strings.Contains(lower, "forcibly closed") ||
		strings.Contains(lower, "eof")
}

func dialRawForTarget(
	ctx context.Context,
	tcpTarget *TCPTarget,
	targetHostPort string,
	dialFn func(context.Context, string, string) (net.Conn, error),
) (net.Conn, error) {
	if tcpTarget != nil && tcpTarget.ViaProxy && tcpTarget.Proxy != nil {
		if tcpTarget.Proxy.IsSOCKS5() {
			return dialSOCKS5(ctx, tcpTarget.ConnectAddr, tcpTarget.Proxy, targetHostPort, dialFn)
		}
		conn, _, _, err := dialTunnel(ctx, tcpTarget.ConnectAddr, tcpTarget.Proxy, targetHostPort, dialFn)
		return conn, err
	}
	addr := targetHostPort
	if tcpTarget != nil && tcpTarget.ConnectAddr != "" {
		addr = tcpTarget.ConnectAddr
	}
	return dialFn(ctx, "tcp", addr)
}

func buildRootPool(opts Options) (*x509.CertPool, []*x509.Certificate, error) {
	if opts.RootCAs != nil {
		return opts.RootCAs, nil, nil
	}

	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}

	var extraCerts []*x509.Certificate
	if envFile := strings.TrimSpace(opts.LookupEnv("SSL_CERT_FILE")); envFile != "" {
		if data, readErr := os.ReadFile(envFile); readErr == nil {
			_ = pool.AppendCertsFromPEM(data)
			extraCerts = append(extraCerts, parsePEMCerts(data)...)
		}
	}

	if opts.CACertFile != "" {
		data, err := os.ReadFile(opts.CACertFile)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read --cacert %q: %w", opts.CACertFile, err)
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, nil, fmt.Errorf("--cacert %q contained no valid PEM certificates", opts.CACertFile)
		}
		extraCerts = append(extraCerts, parsePEMCerts(data)...)
	}

	return pool, extraCerts, nil
}

func parsePEMCerts(data []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				certs = append(certs, c)
			}
		}
	}
	return certs
}

func verifyTLSChain(t *target.Target, certs []*x509.Certificate, rootPool *x509.CertPool, now time.Time, stage *diag.TLSStage) {
	leaf := certs[0]

	// Check time validity explicitly first so expired certs aren't masked by trust errors.
	if now.After(leaf.NotAfter) {
		stage.Status = diag.StatusFail
		stage.Verified = false
		stage.ErrorKind = "cert_expired"
		stage.VerifyError = fmt.Sprintf("certificate expired on %s", leaf.NotAfter.UTC().Format(time.RFC3339))
		stage.Error = stage.VerifyError
		return
	}
	if now.Before(leaf.NotBefore) {
		stage.Status = diag.StatusFail
		stage.Verified = false
		stage.ErrorKind = "cert_not_yet_valid"
		stage.VerifyError = fmt.Sprintf("certificate not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339))
		stage.Error = stage.VerifyError
		return
	}

	verifyName := t.SNI
	if verifyName == "" {
		verifyName = t.Host
	}
	if verifyName != "" {
		if err := leaf.VerifyHostname(verifyName); err != nil {
			stage.Status = diag.StatusFail
			stage.Verified = false
			stage.ErrorKind = "hostname_mismatch"
			stage.VerifyError = err.Error()
			stage.Error = err.Error()
			return
		}
	}

	// Enforce wire-order missing intermediate check before consulting OS/system pools
	// that might silently chase AIA URLs.
	if hasMissingIntermediateIssue(stage.PresentationIssues) {
		stage.Status = diag.StatusFail
		stage.Verified = false
		stage.ErrorKind = "missing_intermediate"
		stage.VerifyError = "server omitted intermediate CA certificate from handshake"
		stage.Error = stage.VerifyError
		return
	}

	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}

	_, verifyErr := leaf.Verify(x509.VerifyOptions{
		DNSName:       verifyName,
		Roots:         rootPool,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if verifyErr == nil {
		stage.Verified = true
		return
	}

	stage.Status = diag.StatusFail
	stage.Verified = false
	stage.VerifyError = verifyErr.Error()
	stage.Error = verifyErr.Error()
	stage.ErrorKind = classifyVerifyError(verifyErr, certs)
}

func classifyVerifyError(err error, certs []*x509.Certificate) string {
	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &invalidErr) {
		if invalidErr.Reason == x509.Expired {
			return "cert_expired"
		}
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return "hostname_mismatch"
	}
	var unknownErr x509.UnknownAuthorityError
	if errors.As(err, &unknownErr) {
		if len(certs) == 1 && isGenuinelySelfSigned(certs[0]) {
			return "self_signed_cert"
		}
		if len(certs) > 0 {
			sorted, _ := sortChainLeafFirst(certs)
			if len(sorted) > 0 {
				terminus := sorted[len(sorted)-1]
				if !isGenuinelySelfSigned(terminus) && len(terminus.IssuingCertificateURL) > 0 {
					return "missing_intermediate"
				}
			}
		}
		return "untrusted_ca"
	}
	return "tls_verify_failed"
}

func classifyTLSHandshakeError(err error, clientCertRequested, clientCertSent bool) string {
	lower := strings.ToLower(err.Error())
	if clientCertRequested && !clientCertSent {
		if strings.Contains(lower, "certificate required") ||
			strings.Contains(lower, "bad certificate") ||
			strings.Contains(lower, "handshake failure") ||
			strings.Contains(lower, "eof") ||
			strings.Contains(lower, "reset") {
			return "mtls_required"
		}
	}
	if strings.Contains(lower, "first record does not look like a tls handshake") ||
		strings.Contains(lower, "oversized record received") {
		return "tls_not_https"
	}
	if strings.Contains(lower, "certificate required") || strings.Contains(lower, "bad certificate") {
		return "mtls_required"
	}
	return "tls_handshake_failed"
}

func buildCertInfos(certs []*x509.Certificate, now time.Time) []diag.CertInfo {
	out := make([]diag.CertInfo, 0, len(certs))
	for i, c := range certs {
		selfSigned := isGenuinelySelfSigned(c)
		role := "intermediate"
		if i == 0 {
			role = "leaf"
		} else if selfSigned {
			role = "root"
		}

		sans := make([]string, 0, len(c.DNSNames)+len(c.IPAddresses))
		sans = append(sans, c.DNSNames...)
		for _, ip := range c.IPAddresses {
			sans = append(sans, ip.String())
		}

		days := int(math.Floor(c.NotAfter.Sub(now).Hours() / 24.0))
		alg, bits := certKeyInfo(c)

		out = append(out, diag.CertInfo{
			Index:              i,
			Role:               role,
			Subject:            c.Subject.String(),
			CommonName:         c.Subject.CommonName,
			Issuer:             c.Issuer.String(),
			IsCA:               c.IsCA,
			IsSelfSigned:       selfSigned,
			NotBefore:          c.NotBefore,
			NotAfter:           c.NotAfter,
			DaysRemaining:      days,
			SANs:               sans,
			AIAIssuingURLs:     append([]string(nil), c.IssuingCertificateURL...),
			KeyAlgorithm:       alg,
			KeyBits:            bits,
			SignatureAlgorithm: c.SignatureAlgorithm.String(),
			SHA256Fingerprint:  certFingerprint(c),
		})
	}
	return out
}

func certKeyInfo(c *x509.Certificate) (string, int) {
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return c.PublicKeyAlgorithm.String(), 0
	}
}

func decodeAcceptableCAs(rawDNs [][]byte) []string {
	if len(rawDNs) == 0 {
		return nil
	}
	cas := make([]string, 0, len(rawDNs))
	for _, raw := range rawDNs {
		var rdn pkix.RDNSequence
		if _, err := asn1.Unmarshal(raw, &rdn); err == nil {
			var name pkix.Name
			name.FillFromRDNSequence(&rdn)
			cas = append(cas, name.String())
		}
	}
	return cas
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func dialRedirectRaw(
	ctx context.Context,
	proxyTargetAddr string,
	directDialAddr string,
	proxy *ProxyDecision,
	opts Options,
) (net.Conn, error) {
	if proxy != nil && proxy.Active && proxy.ParsedURL != nil {
		proxyAddr := net.JoinHostPort(proxy.ParsedURL.Hostname(), defaultPortForProxy(proxy.ParsedURL))
		if proxy.IsSOCKS5() {
			return dialSOCKS5(ctx, proxyAddr, proxy, proxyTargetAddr, opts.DialContext)
		}
		conn, _, _, err := dialTunnel(ctx, proxyAddr, proxy, proxyTargetAddr, opts.DialContext)
		return conn, err
	}
	return opts.DialContext(ctx, "tcp", directDialAddr)
}

// dialAndInspectRedirectTLS dials and verifies a redirected HTTPS hop so cross-host
// redirects send the right SNI and http->https upgrades still run full cert checks.
func dialAndInspectRedirectTLS(
	ctx context.Context,
	addr string,
	dialAddr string,
	proxy *ProxyDecision,
	opts Options,
) (*tls.Conn, *diag.TLSStage, *tlsProbeSession, error) {
	opts = opts.withDefaults()
	redirectHost, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		redirectHost = addr
	}
	redirectSNI := ""
	if net.ParseIP(redirectHost) == nil {
		redirectSNI = redirectHost
	}

	start := time.Now()
	stage := &diag.TLSStage{
		Status:     diag.StatusOK,
		ServerName: redirectSNI,
	}

	var clientCert tls.Certificate
	hasClientCert := false
	if opts.ClientCertFile != "" && opts.ClientKeyFile != "" {
		loaded, err := tls.LoadX509KeyPair(opts.ClientCertFile, opts.ClientKeyFile)
		if err != nil {
			stage.Status = diag.StatusFail
			stage.ErrorKind = "client_cert_load_failed"
			stage.Error = fmt.Sprintf("failed to load client cert/key: %v", err)
			stage.DurationMs = elapsedMs(start)
			return nil, stage, nil, err
		}
		clientCert = loaded
		hasClientCert = true
	}

	rootPool, extraRoots, poolErr := buildRootPool(opts)
	if poolErr != nil {
		stage.Status = diag.StatusFail
		stage.ErrorKind = "ca_load_failed"
		stage.Error = poolErr.Error()
		stage.DurationMs = elapsedMs(start)
		return nil, stage, nil, poolErr
	}

	session := &tlsProbeSession{}
	session.config = &tls.Config{
		ServerName:         redirectSNI,
		InsecureSkipVerify: true, //nolint:gosec // Redirect probe inspects wire-order certs before strict verification.
		MinVersion:         tls.VersionTLS10,
		NextProtos:         []string{"h2", "http/1.1"},
		GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			session.mu.Lock()
			defer session.mu.Unlock()
			session.clientCertRequested = true
			session.acceptableCAs = decodeAcceptableCAs(info.AcceptableCAs)
			if hasClientCert {
				session.clientCertSent = true
				return &clientCert, nil
			}
			return &tls.Certificate{}, nil
		},
	}

	rawConn, err := dialRedirectRaw(ctx, addr, dialAddr, proxy, opts)
	if err != nil {
		stage.Status = diag.StatusFail
		stage.ErrorKind, stage.Error = classifyDialError(err)
		stage.DurationMs = elapsedMs(start)
		return nil, stage, nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	tlsConn := tls.Client(rawConn, session.config)
	handshakeStart := time.Now()
	handshakeErr := tlsConn.HandshakeContext(ctx)
	stage.DurationMs = elapsedMs(handshakeStart)

	req, sent, cas := session.snapshot()
	stage.ClientCertRequested = req
	stage.ClientCertSent = sent
	stage.AcceptableCAs = cas

	if handshakeErr != nil && shouldRetryClassicalCurves(handshakeErr, req, sent) {
		_ = rawConn.Close()
		retryConn, retryDialErr := dialRedirectRaw(ctx, addr, dialAddr, proxy, opts)
		if retryDialErr == nil {
			if deadline, ok := ctx.Deadline(); ok {
				_ = retryConn.SetDeadline(deadline)
			}
			classicalCurves := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
			classicalCfg := session.config.Clone()
			classicalCfg.CurvePreferences = classicalCurves
			session.resetClientCertSpy()

			retryTLS := tls.Client(retryConn, classicalCfg)
			retryStart := time.Now()
			retryErr := retryTLS.HandshakeContext(ctx)
			if retryErr == nil {
				rawConn = retryConn
				tlsConn = retryTLS
				handshakeErr = nil
				stage.DurationMs = elapsedMs(retryStart)
				stage.PQFallback = true
				session.config.CurvePreferences = classicalCurves
				req, sent, cas = session.snapshot()
				stage.ClientCertRequested = req
				stage.ClientCertSent = sent
				stage.AcceptableCAs = cas
			} else {
				_ = retryConn.Close()
			}
		}
	}

	if handshakeErr != nil {
		_ = rawConn.Close()
		stage.Status = diag.StatusFail
		stage.Error = handshakeErr.Error()
		stage.ErrorKind = classifyTLSHandshakeError(handshakeErr, req, sent)
		return nil, stage, session, handshakeErr
	}

	state := tlsConn.ConnectionState()
	stage.Version = tlsVersionName(state.Version)
	stage.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	stage.ALPN = state.NegotiatedProtocol
	stage.OCSPStapled = len(state.OCSPResponse) > 0

	if len(state.PeerCertificates) == 0 {
		_ = tlsConn.Close()
		stage.Status = diag.StatusFail
		stage.ErrorKind = "tls_no_certificates"
		stage.Error = "server presented no TLS certificates"
		return nil, stage, session, errors.New(stage.Error)
	}

	now := opts.Now()
	stage.Certificates = buildCertInfos(state.PeerCertificates, now)
	stage.PresentationIssues = AnalyzePresentation(state.PeerCertificates)

	hopTarget := &target.Target{Host: redirectHost, SNI: redirectSNI}
	verifyTLSChain(hopTarget, state.PeerCertificates, rootPool, now, stage)
	if detected, vendor, issuer := DetectCorporateMITM(state.PeerCertificates); detected {
		trusted := stage.Verified
		stage.CorporateMITM = &diag.CorporateMITMInfo{
			Detected: true,
			Vendor:   vendor,
			Issuer:   issuer,
			Trusted:  trusted,
		}
		if !trusted && (stage.ErrorKind == "untrusted_ca" || stage.ErrorKind == "self_signed_cert") {
			stage.ErrorKind = "corporate_mitm_untrusted"
		}
	}
	if opts.CheckOCSP {
		ocspRes := checkOCSP(ctx, state.PeerCertificates, extraRoots, state.OCSPResponse, proxy, opts)
		stage.OCSP = ocspRes
		if ocspRes != nil && ocspRes.Status == "revoked" && stage.Status == diag.StatusOK {
			stage.Status = diag.StatusFail
			stage.Verified = false
			stage.ErrorKind = "cert_revoked"
			source := "OCSP"
			if strings.EqualFold(ocspRes.Method, "crl") {
				source = "CRL"
			}
			stage.Error = fmt.Sprintf("certificate revoked according to %s (%s)", source, ocspRes.ResponderURL)
		}
	}

	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, stage, session, nil
}

package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/redact"
	"github.com/GBerghoff/whyhttps/internal/target"
)

const (
	maxInspectBodyBytes  = 16 * 1024
	maxChunkedDrainBytes = 48 * 1024
)

type redirectTLSState struct {
	mu       sync.Mutex
	hopTLS   *diag.TLSStage
	hopSess  *tlsProbeSession
	insecure bool
}

func (s *redirectTLSState) record(hopTLS *diag.TLSStage, hopSess *tlsProbeSession) {
	s.mu.Lock()
	s.hopTLS = hopTLS
	s.hopSess = hopSess
	if hopTLS != nil && !hopTLS.Verified {
		s.insecure = true
	}
	s.mu.Unlock()
}

func (s *redirectTLSState) syncTo(tlsStage *diag.TLSStage, httpStage *diag.HTTPStage) (*diag.TLSStage, *tlsProbeSession) {
	s.mu.Lock()
	hopTLS := s.hopTLS
	hopSess := s.hopSess
	insec := s.insecure
	s.mu.Unlock()

	if tlsStage != nil && hopTLS != nil {
		if tlsStage.Status != diag.StatusFail {
			*tlsStage = *hopTLS
		}
	}
	if insec {
		httpStage.ProbedInsecure = true
	}
	return hopTLS, hopSess
}

type hopZeroTrace struct {
	mu          sync.Mutex
	wroteReqAt  time.Time
	firstByteAt time.Time
}

func (ht *hopZeroTrace) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		WroteRequest: func(_ httptrace.WroteRequestInfo) {
			ht.mu.Lock()
			if ht.wroteReqAt.IsZero() {
				ht.wroteReqAt = time.Now()
			}
			ht.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			ht.mu.Lock()
			if ht.firstByteAt.IsZero() {
				ht.firstByteAt = time.Now()
			}
			ht.mu.Unlock()
		},
	}
}

func (ht *hopZeroTrace) computeTTFB(hopDur float64) float64 {
	ht.mu.Lock()
	fb, wr := ht.firstByteAt, ht.wroteReqAt
	ht.mu.Unlock()
	if fb.IsZero() {
		return 0
	}
	if !wr.IsZero() && fb.After(wr) {
		return float64(fb.Sub(wr).Microseconds()) / 1000.0
	}
	return hopDur
}

func (ht *hopZeroTrace) firstByte() time.Time {
	ht.mu.Lock()
	defer ht.mu.Unlock()
	return ht.firstByteAt
}

// RunHTTP performs the HTTP request, traces redirects, records TTFB/Transfer timings,
// and detects TLS 1.3 post-handshake mTLS rejections.
func RunHTTP(
	ctx context.Context,
	t *target.Target,
	tcpTarget *TCPTarget,
	proxy *ProxyDecision,
	tlsStage *diag.TLSStage,
	tlsSession *tlsProbeSession,
	opts Options,
) (*diag.HTTPStage, diag.TimingsMs) {
	opts = opts.withDefaults()
	var timings diag.TimingsMs
	start := time.Now()

	stage := &diag.HTTPStage{
		Status:         diag.StatusOK,
		Method:         strings.ToUpper(opts.Method),
		ProbedInsecure: t.Scheme == "https" && tlsStage != nil && !tlsStage.Verified,
	}

	reqHeaders, hasSensitiveAuth := parseRequestHeaders(opts.Headers)
	var redirTLS redirectTLSState
	client := buildDiagnosticHTTPClientWithRedirectHook(t, tcpTarget, proxy, tlsSession, opts, redirTLS.record)
	defer client.CloseIdleConnections()

	curURL := t.RawURL
	seen := map[string]bool{curURL.String(): true}
	var (
		hops      []diag.RedirectHop
		stripAuth bool
		finalResp *http.Response
		trace0    hopZeroTrace
	)

	curMethod := stage.Method
	for hopIdx := 0; ; hopIdx++ {
		hopStart := time.Now()
		req, err := http.NewRequestWithContext(ctx, curMethod, curURL.String(), nil)
		if err != nil {
			stage.Status = diag.StatusFail
			stage.ErrorKind = "http_request_error"
			stage.Error = err.Error()
			stage.DurationMs = elapsedMs(start)
			return stage, timings
		}
		req.Header.Set("User-Agent", "whyhttps/0.1")
		applyRequestHeaders(req, reqHeaders, stripAuth)
		if hopIdx == 0 {
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace0.clientTrace()))
		}

		resp, err := client.Do(req)
		hopTLS, hopSess := redirTLS.syncTo(tlsStage, stage)
		if err != nil {
			handleHTTPTransportError(err, stage, tlsStage, tlsSession, hopTLS, hopSess, hops)
			stage.DurationMs = elapsedMs(start)
			return stage, timings
		}

		hopDur := elapsedMs(hopStart)
		if hopIdx == 0 {
			timings.TTFB = trace0.computeTTFB(hopDur)
		}

		location := resp.Header.Get("Location")
		if !isRedirectStatus(resp.StatusCode) || location == "" || opts.MaxRedirects == 0 {
			finalResp = resp
			break
		}
		_ = resp.Body.Close()

		nextURL, errMsg := parseRedirectLocation(curURL, location)
		if errMsg != "" {
			stage.Status = diag.StatusFail
			stage.ErrorKind = "http_invalid_redirect"
			stage.Error = errMsg
			stage.Hops = hops
			stage.DurationMs = elapsedMs(start)
			return stage, timings
		}

		hop, nextStr := buildRedirectHop(curURL, nextURL, resp, hopDur, hasSensitiveAuth, stage, &stripAuth)
		hops = append(hops, hop)

		if stopReason := checkRedirectBounds(seen, nextStr, hop.Location, len(hops), opts.MaxRedirects, stage); stopReason != "" {
			stage.Hops = hops
			stage.DurationMs = elapsedMs(start)
			return stage, timings
		}
		if shouldRewriteRedirectToGet(resp.StatusCode, curMethod) {
			if curMethod == http.MethodPost {
				stage.PostRedirectedToGet = true
			}
			curMethod = http.MethodGet
		}
		seen[nextStr] = true
		curURL = nextURL
	}
	defer func() { _ = finalResp.Body.Close() }()

	populateFinalHTTPResponse(finalResp, curURL, hops, &trace0, tlsStage, tlsSession, stage, &timings)
	stage.DurationMs = elapsedMs(start)
	return stage, timings
}

func handleHTTPTransportError(
	err error,
	stage *diag.HTTPStage,
	tlsStage *diag.TLSStage,
	tlsSession *tlsProbeSession,
	hopTLS *diag.TLSStage,
	hopSess *tlsProbeSession,
	hops []diag.RedirectHop,
) {
	stage.Hops = hops
	activeSess := tlsSession
	if hopSess != nil {
		activeSess = hopSess
	}
	if activeSess != nil && tlsStage != nil && isMTLSPostHandshakeErr(err) {
		requested, sent, cas := activeSess.snapshot()
		if requested && !sent {
			tlsStage.Status = diag.StatusFail
			tlsStage.Verified = false
			tlsStage.ClientCertRequested = true
			tlsStage.AcceptableCAs = cas
			tlsStage.ErrorKind = "mtls_required"
			tlsStage.Error = err.Error()

			stage.Status = diag.StatusSkip
			stage.Skipped = true
			stage.SkipReason = "aborted by TLS post-handshake mTLS alert"
			return
		}
	}
	if hopTLS != nil && hopTLS.Status == diag.StatusFail && !strings.HasPrefix(hopTLS.ErrorKind, "tcp_") {
		stage.Status = diag.StatusSkip
		stage.Skipped = true
		stage.SkipReason = "TLS handshake did not complete on redirect target"
		return
	}
	stage.Status = diag.StatusFail
	stage.ErrorKind = classifyHTTPError(err)
	stage.Error = err.Error()
}

func parseRedirectLocation(curURL *url.URL, location string) (*url.URL, string) {
	safeLocation := redact.SanitizeTerminal(location)
	nextURL, err := curURL.Parse(location)
	if err != nil {
		return nil, fmt.Sprintf("invalid redirect Location %q: %v", safeLocation, err)
	}
	nextScheme := strings.ToLower(nextURL.Scheme)
	if (nextScheme != "http" && nextScheme != "https") || nextURL.Host == "" {
		return nil, fmt.Sprintf("unsupported redirect Location %q (expected http or https URL)", safeLocation)
	}
	return nextURL, ""
}

func buildRedirectHop(
	curURL, nextURL *url.URL,
	resp *http.Response,
	hopDur float64,
	hasSensitiveAuth bool,
	stage *diag.HTTPStage,
	stripAuth *bool,
) (diag.RedirectHop, string) {
	crossOrigin := originKey(curURL) != originKey(nextURL)
	downgrade := strings.EqualFold(curURL.Scheme, "https") && strings.EqualFold(nextURL.Scheme, "http")
	if downgrade {
		stage.DowngradedToHTTP = true
	}
	if crossOrigin && hasSensitiveAuth {
		stage.AuthStrippedOnRedirect = true
		*stripAuth = true
	}

	redactedCur, _ := redact.URL(curURL.String())
	redactedLoc, _ := redact.URL(nextURL.String())
	hop := diag.RedirectHop{
		URL:         redact.SanitizeTerminal(redactedCur),
		StatusCode:  resp.StatusCode,
		Status:      redact.SanitizeTerminal(resp.Status),
		Location:    redact.SanitizeTerminal(redactedLoc),
		DurationMs:  hopDur,
		CrossOrigin: crossOrigin,
		Downgrade:   downgrade,
	}
	return hop, nextURL.String()
}

func checkRedirectBounds(seen map[string]bool, nextStr, redactedLoc string, hopCount, maxHops int, stage *diag.HTTPStage) string {
	if seen[nextStr] {
		stage.RedirectLoop = true
		stage.Status = diag.StatusFail
		stage.ErrorKind = "redirect_loop"
		stage.Error = fmt.Sprintf("redirect loop detected at %s", redactedLoc)
		return stage.ErrorKind
	}
	if hopCount >= maxHops {
		stage.Status = diag.StatusFail
		stage.ErrorKind = "max_redirects"
		stage.Error = fmt.Sprintf("exceeded max redirects (%d)", maxHops)
		return stage.ErrorKind
	}
	return ""
}

func populateFinalHTTPResponse(
	finalResp *http.Response,
	curURL *url.URL,
	hops []diag.RedirectHop,
	trace0 *hopZeroTrace,
	tlsStage *diag.TLSStage,
	tlsSession *tlsProbeSession,
	stage *diag.HTTPStage,
	timings *diag.TimingsMs,
) {
	transferStart := time.Now()
	bodySnippet, totalRead := readResponseBody(finalResp, maxInspectBodyBytes, maxChunkedDrainBytes)
	if fb := trace0.firstByte(); len(hops) == 0 && !fb.IsZero() {
		timings.Transfer = float64(time.Since(fb).Microseconds()) / 1000.0
	} else {
		timings.Transfer = elapsedMs(transferStart)
	}

	finalRedacted, _ := redact.URL(curURL.String())
	stage.FinalURL = redact.SanitizeTerminal(finalRedacted)
	stage.StatusCode = finalResp.StatusCode
	stage.HTTPStatus = redact.SanitizeTerminal(finalResp.Status)
	stage.Protocol = redact.SanitizeTerminal(finalResp.Proto)
	stage.Hops = hops
	stage.Headers = redact.Headers(finalResp.Header)
	stage.ContentType = redact.SanitizeTerminal(finalResp.Header.Get("Content-Type"))
	stage.BodyBytes = totalRead
	if altSvc := redact.SanitizeTerminal(strings.Join(finalResp.Header.Values("Alt-Svc"), ", ")); altSvc != "" {
		stage.AltSvc = altSvc
		stage.HTTP3Advertised = advertisesHTTP3(altSvc)
	}

	classifyFinalHTTPStatus(finalResp, curURL, bodySnippet, stage, tlsStage, tlsSession)
}

func classifyFinalHTTPStatus(
	finalResp *http.Response,
	curURL *url.URL,
	bodySnippet []byte,
	stage *diag.HTTPStage,
	tlsStage *diag.TLSStage,
	tlsSession *tlsProbeSession,
) {
	lowerBody := strings.ToLower(string(bodySnippet))
	if finalResp.StatusCode == http.StatusBadRequest && strings.EqualFold(curURL.Scheme, "http") &&
		strings.Contains(lowerBody, "plain http request was sent to https port") {
		stage.PlainHTTPOnHTTPSPort = true
		stage.Status = diag.StatusFail
		stage.ErrorKind = "plain_http_on_https_port"
		stage.Error = "HTTP 400: plain HTTP request was sent to an HTTPS port"
		return
	}

	if finalResp.StatusCode == http.StatusBadRequest && tlsStage != nil && checkHTTP400MTLS(lowerBody, tlsStage, tlsSession) {
		stage.Status = diag.StatusFail
		stage.ErrorKind = "mtls_http_rejected"
		stage.Error = fmt.Sprintf("HTTP %d (%s): missing client certificate", finalResp.StatusCode, stage.HTTPStatus)
		return
	}

	if finalResp.StatusCode < 400 {
		return
	}
	stage.Status = diag.StatusFail
	stage.ResponsePreview = sanitizeResponsePreview(bodySnippet)
	if detected, vendor := detectWAFChallenge(finalResp.StatusCode, finalResp.Header, bodySnippet); detected {
		stage.WAFDetected = true
		stage.WAFVendor = vendor
		stage.ErrorKind = "waf_blocked"
		stage.Error = fmt.Sprintf("HTTP %d (%s): blocked or challenged by %s", finalResp.StatusCode, stage.HTTPStatus, vendor)
		return
	}
	stage.ErrorKind = "http_status_error"
	stage.Error = fmt.Sprintf("HTTP %d (%s)", finalResp.StatusCode, stage.HTTPStatus)
}

func checkHTTP400MTLS(lowerBody string, tlsStage *diag.TLSStage, tlsSession *tlsProbeSession) bool {
	requested, sent, cas := tlsStage.ClientCertRequested, tlsStage.ClientCertSent, tlsStage.AcceptableCAs
	if tlsSession != nil {
		if sReq, sSent, sCas := tlsSession.snapshot(); sReq {
			requested, sent, cas = sReq, sSent, sCas
		}
	}
	if !requested || sent {
		return false
	}
	if !strings.Contains(lowerBody, "no required ssl certificate was sent") && !strings.Contains(lowerBody, "ssl certificate error") {
		return false
	}
	tlsStage.Status = diag.StatusFail
	tlsStage.Verified = false
	tlsStage.ClientCertRequested = true
	tlsStage.AcceptableCAs = cas
	tlsStage.ErrorKind = "mtls_required"
	tlsStage.Error = "server rejected missing client certificate (HTTP 400)"
	return true
}

func buildDiagnosticHTTPClient(
	t *target.Target,
	tcpTarget *TCPTarget,
	proxy *ProxyDecision,
	tlsSession *tlsProbeSession,
	opts Options,
) *http.Client {
	return buildDiagnosticHTTPClientWithRedirectHook(t, tcpTarget, proxy, tlsSession, opts, nil)
}

func buildDiagnosticHTTPClientWithRedirectHook(
	t *target.Target,
	tcpTarget *TCPTarget,
	proxy *ProxyDecision,
	tlsSession *tlsProbeSession,
	opts Options,
	onRedirectTLS func(*diag.TLSStage, *tlsProbeSession),
) *http.Client {
	tlsCfg := baseHTTPClientTLSConfig(tlsSession)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)

	transport := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
		TLSClientConfig:   tlsCfg,
		Proxy:             makeHTTPOnlyProxyFunc(proxy),
		DialContext:       makePlainDialContext(t, tcpTarget, proxy, opts),
		DialTLSContext:    makeTLSDialContext(t, tcpTarget, proxy, tlsSession, tlsCfg, opts, onRedirectTLS),
		Protocols:         protocols,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   opts.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func baseHTTPClientTLSConfig(tlsSession *tlsProbeSession) *tls.Config {
	if tlsSession != nil && tlsSession.config != nil {
		return tlsSession.config.Clone()
	}
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // Diagnostic client matches probed TLS parameters.
		MinVersion:         tls.VersionTLS10,
		NextProtos:         []string{"h2", "http/1.1"},
	}
}

func makeHTTPOnlyProxyFunc(proxy *ProxyDecision) func(*http.Request) (*url.URL, error) {
	if proxy == nil || !proxy.Active || proxy.ParsedURL == nil || proxy.IsSOCKS5() {
		return nil
	}
	proxyURL := proxy.ParsedURL
	return func(req *http.Request) (*url.URL, error) {
		if strings.EqualFold(req.URL.Scheme, "http") {
			return proxyURL, nil
		}
		return nil, nil
	}
}

func makePlainDialContext(
	t *target.Target,
	tcpTarget *TCPTarget,
	proxy *ProxyDecision,
	opts Options,
) func(context.Context, string, string) (net.Conn, error) {
	initialHostPort := t.HostPort
	if proxy != nil && proxy.Active && proxy.IsSOCKS5() && tcpTarget != nil {
		proxyAddr := tcpTarget.ConnectAddr
		return func(dCtx context.Context, _, addr string) (net.Conn, error) {
			if t.Scheme == "http" && addr == initialHostPort {
				if c := tcpTarget.TakeConn(); c != nil {
					return c, nil
				}
			}
			return dialSOCKS5(dCtx, proxyAddr, proxy, addr, opts.DialContext)
		}
	}
	if tcpTarget != nil && !tcpTarget.ViaProxy && tcpTarget.ConnectAddr != "" {
		connectAddr := tcpTarget.ConnectAddr
		return func(dCtx context.Context, network, addr string) (net.Conn, error) {
			if t.Scheme == "http" && addr == initialHostPort {
				if c := tcpTarget.TakeConn(); c != nil {
					return c, nil
				}
				return opts.DialContext(dCtx, network, connectAddr)
			}
			return opts.DialContext(dCtx, network, addr)
		}
	}
	return opts.DialContext
}

func makeTLSDialContext(
	t *target.Target,
	tcpTarget *TCPTarget,
	proxy *ProxyDecision,
	tlsSession *tlsProbeSession,
	tlsCfg *tls.Config,
	opts Options,
	onRedirectTLS func(*diag.TLSStage, *tlsProbeSession),
) func(context.Context, string, string) (net.Conn, error) {
	initialHostPort := t.HostPort
	return func(dCtx context.Context, _, addr string) (net.Conn, error) {
		if t.Scheme == "https" && addr == initialHostPort {
			return dialInitialHTTPSOrigin(dCtx, addr, tcpTarget, proxy, tlsSession, tlsCfg, opts)
		}
		dialAddr := resolveRedirectDialAddr(addr, t.Host, proxy, opts)
		tc, hopTLS, hopSess, err := dialAndInspectRedirectTLS(dCtx, addr, dialAddr, proxy, opts)
		if onRedirectTLS != nil {
			onRedirectTLS(hopTLS, hopSess)
		}
		return tc, err
	}
}

func dialInitialHTTPSOrigin(
	dCtx context.Context,
	addr string,
	tcpTarget *TCPTarget,
	proxy *ProxyDecision,
	tlsSession *tlsProbeSession,
	tlsCfg *tls.Config,
	opts Options,
) (net.Conn, error) {
	if tlsSession != nil {
		if reused := tlsSession.takeConn(); reused != nil {
			return reused, nil
		}
	}
	dialAddr := addr
	if (proxy == nil || !proxy.Active) && tcpTarget != nil && !tcpTarget.ViaProxy && tcpTarget.ConnectAddr != "" {
		dialAddr = tcpTarget.ConnectAddr
	}
	rawConn, err := dialRedirectRaw(dCtx, addr, dialAddr, proxy, opts)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(rawConn, tlsCfg.Clone())
	if err := tc.HandshakeContext(dCtx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return tc, nil
}

func resolveRedirectDialAddr(addr, origHost string, proxy *ProxyDecision, opts Options) string {
	if (proxy != nil && proxy.Active) || opts.ResolveIP == "" {
		return addr
	}
	rHost, rPort, err := net.SplitHostPort(addr)
	if err == nil && strings.EqualFold(rHost, origHost) {
		return net.JoinHostPort(opts.ResolveIP, rPort)
	}
	return addr
}

func parseRequestHeaders(raw []string) (http.Header, bool) {
	h := http.Header{}
	hasAuth := false
	for _, line := range raw {
		if strings.ContainsAny(line, "\r\n\x00") {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if k == "" || containsHeaderControlChars(k) {
			continue
		}
		h.Add(k, v)
		if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") {
			hasAuth = true
		}
	}
	return h, hasAuth
}

func applyRequestHeaders(req *http.Request, src http.Header, stripAuth bool) {
	for k, vals := range src {
		if stripAuth && (strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie")) {
			continue
		}
		if len(vals) == 0 {
			continue
		}
		if strings.EqualFold(k, "Host") {
			req.Host = vals[len(vals)-1]
			continue
		}
		if strings.EqualFold(k, "User-Agent") {
			req.Header.Set("User-Agent", vals[len(vals)-1])
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
}

func detectWAFChallenge(statusCode int, h http.Header, body []byte) (bool, string) {
	if statusCode != http.StatusForbidden && statusCode != http.StatusTooManyRequests && statusCode != http.StatusServiceUnavailable {
		return false, ""
	}
	lowerServer := strings.ToLower(h.Get("Server"))
	lowerBody := strings.ToLower(string(body))

	if h.Get("Cf-Mitigated") != "" || (isCloudflareResponse(lowerServer, h) && hasCloudflareChallengeBody(lowerBody)) {
		return true, "Cloudflare"
	}
	if h.Get("X-Amzn-Waf-Action") != "" {
		return true, "AWS WAF"
	}
	if strings.Contains(lowerServer, "cloudfront") && strings.Contains(lowerBody, "request blocked") {
		return true, "AWS CloudFront WAF"
	}
	if (strings.Contains(lowerServer, "akamai") || h.Get("Akamai-Grn") != "") &&
		strings.Contains(lowerBody, "access denied") && strings.Contains(lowerBody, "reference #") {
		return true, "Akamai"
	}
	if h.Get("X-Datadome") != "" || h.Get("X-Datadome-Cid") != "" {
		return true, "DataDome"
	}
	if h.Get("X-Iinfo") != "" || strings.Contains(lowerBody, "_incapsula_resource") {
		return true, "Imperva"
	}
	if h.Get("X-Sucuri-Block") != "" || (h.Get("X-Sucuri-Id") != "" && strings.Contains(lowerBody, "sucuri website firewall")) {
		return true, "Sucuri"
	}
	return false, ""
}

func isCloudflareResponse(lowerServer string, h http.Header) bool {
	return strings.Contains(lowerServer, "cloudflare") || h.Get("Cf-Ray") != ""
}

func hasCloudflareChallengeBody(lowerBody string) bool {
	for _, marker := range []string{
		"attention required! | cloudflare",
		"<title>just a moment...</title>",
		"_cf_chl_opt",
		"cf-browser-verification",
		"error code: 1010",
		"error code: 1015",
		"error code: 1020",
	} {
		if strings.Contains(lowerBody, marker) {
			return true
		}
	}
	return false
}

func readResponseBody(resp *http.Response, inspectLimit, chunkedDrainLimit int64) ([]byte, int64) {
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, inspectLimit))
	readBytes := int64(len(snippet))
	if resp.ContentLength >= 0 {
		if resp.ContentLength > readBytes {
			return snippet, resp.ContentLength
		}
		return snippet, readBytes
	}
	if readBytes < inspectLimit || chunkedDrainLimit <= 0 {
		return snippet, readBytes
	}
	extra, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, chunkedDrainLimit))
	return snippet, readBytes + extra
}

func isRedirectStatus(code int) bool {
	return code == http.StatusMovedPermanently ||
		code == http.StatusFound ||
		code == http.StatusSeeOther ||
		code == http.StatusTemporaryRedirect ||
		code == http.StatusPermanentRedirect
}

func shouldRewriteRedirectToGet(code int, method string) bool {
	if method == http.MethodGet || method == http.MethodHead {
		return false
	}
	return code == http.StatusMovedPermanently || code == http.StatusFound || code == http.StatusSeeOther
}

func sanitizeResponsePreview(body []byte) string {
	trimmed := strings.TrimSpace(redact.SanitizeTerminal(string(body)))
	if trimmed == "" {
		return ""
	}
	trimmed = strings.Join(strings.Fields(trimmed), " ")
	const maxRunes = 200
	runes := []rune(trimmed)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "..."
	}
	return trimmed
}

func originKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "http") {
			port = "80"
		} else {
			port = "443"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

func isMTLSPostHandshakeErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "certificate required") ||
		strings.Contains(lower, "bad certificate") ||
		strings.Contains(lower, "handshake failure") ||
		strings.Contains(lower, "eof")
}

func classifyHTTPError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "http_timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "http_timeout"
	}
	return "http_request_error"
}

func advertisesHTTP3(altSvc string) bool {
	if strings.TrimSpace(altSvc) == "" || strings.EqualFold(strings.TrimSpace(altSvc), "clear") {
		return false
	}
	for _, entry := range strings.Split(altSvc, ",") {
		proto := strings.TrimSpace(entry)
		if proto == "" {
			continue
		}
		if eq := strings.IndexByte(proto, '='); eq > 0 {
			alpn := strings.ToLower(strings.TrimSpace(proto[:eq]))
			if alpn == "h3" || strings.HasPrefix(alpn, "h3-") {
				return true
			}
		}
	}
	return false
}

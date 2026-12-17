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

	"golang.org/x/net/http2"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/redact"
	"github.com/GBerghoff/whyhttps/internal/target"
)

const maxInspectBodyBytes = 64 * 1024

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

	probedInsecure := t.Scheme == "https" && tlsStage != nil && !tlsStage.Verified
	stage := &diag.HTTPStage{
		Status:         diag.StatusOK,
		Method:         strings.ToUpper(opts.Method),
		ProbedInsecure: probedInsecure,
	}

	reqHeaders, hasSensitiveAuth := parseRequestHeaders(opts.Headers)
	client := buildDiagnosticHTTPClient(t, tcpTarget, proxy, tlsSession, opts)
	defer client.CloseIdleConnections()

	curURL := t.RawURL
	seen := map[string]bool{curURL.String(): true}
	var hops []diag.RedirectHop
	stripAuth := false
	maxHops := opts.MaxRedirects

	var finalResp *http.Response
	var traceMu sync.Mutex
	var firstByteAt time.Time
	var wroteReqAt time.Time

	for hopIdx := 0; ; hopIdx++ {
		hopStart := time.Now()
		req, err := http.NewRequestWithContext(ctx, stage.Method, curURL.String(), nil)
		if err != nil {
			stage.Status = diag.StatusFail
			stage.ErrorKind = "http_request_error"
			stage.Error = err.Error()
			stage.DurationMs = elapsedMs(start)
			return stage, timings
		}
		req.Header.Set("User-Agent", "whyhttps/0.1")
		applyHeaders(req.Header, reqHeaders, stripAuth)

		if hopIdx == 0 {
			trace := &httptrace.ClientTrace{
				WroteRequest: func(_ httptrace.WroteRequestInfo) {
					traceMu.Lock()
					if wroteReqAt.IsZero() {
						wroteReqAt = time.Now()
					}
					traceMu.Unlock()
				},
				GotFirstResponseByte: func() {
					traceMu.Lock()
					if firstByteAt.IsZero() {
						firstByteAt = time.Now()
					}
					traceMu.Unlock()
				},
			}
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
		}

		resp, err := client.Do(req)
		if err != nil {
			// Check for TLS 1.3 post-handshake mTLS alert.
			if tlsSession != nil {
				requested, sent, cas := tlsSession.snapshot()
				if requested && !sent && isMTLSPostHandshakeErr(err) && tlsStage != nil {
					tlsStage.Status = diag.StatusFail
					tlsStage.Verified = false
					tlsStage.ClientCertRequested = true
					tlsStage.AcceptableCAs = cas
					tlsStage.ErrorKind = "mtls_required"
					tlsStage.Error = err.Error()

					stage.Status = diag.StatusSkip
					stage.Skipped = true
					stage.SkipReason = "aborted by TLS post-handshake mTLS alert"
					stage.DurationMs = elapsedMs(start)
					return stage, timings
				}
			}

			stage.Status = diag.StatusFail
			stage.ErrorKind = classifyHTTPError(err)
			stage.Error = err.Error()
			stage.Hops = hops
			stage.DurationMs = elapsedMs(start)
			return stage, timings
		}

		hopDur := elapsedMs(hopStart)
		if hopIdx == 0 {
			traceMu.Lock()
			fb, wr := firstByteAt, wroteReqAt
			traceMu.Unlock()
			if !fb.IsZero() {
				if !wr.IsZero() && fb.After(wr) {
					timings.TTFB = float64(fb.Sub(wr).Microseconds()) / 1000.0
				} else {
					timings.TTFB = hopDur
				}
			}
		}

		location := resp.Header.Get("Location")
		isRedirect := isRedirectStatus(resp.StatusCode) && location != ""

		if !isRedirect || maxHops == 0 {
			finalResp = resp
			break
		}

		_ = resp.Body.Close()
		nextURL, parseErr := curURL.Parse(location)
		if parseErr != nil {
			stage.Status = diag.StatusFail
			stage.ErrorKind = "http_invalid_redirect"
			stage.Error = fmt.Sprintf("invalid redirect Location %q: %v", location, parseErr)
			stage.Hops = hops
			stage.DurationMs = elapsedMs(start)
			return stage, timings
		}

		crossOrigin := originKey(curURL) != originKey(nextURL)
		downgrade := strings.EqualFold(curURL.Scheme, "https") && strings.EqualFold(nextURL.Scheme, "http")
		if downgrade {
			stage.DowngradedToHTTP = true
		}
		if crossOrigin && hasSensitiveAuth {
			stage.AuthStrippedOnRedirect = true
			stripAuth = true
		}

		redactedCur, _ := redact.URL(curURL.String())
		redactedLoc, _ := redact.URL(nextURL.String())
		hops = append(hops, diag.RedirectHop{
			URL:         redactedCur,
			StatusCode:  resp.StatusCode,
			Status:      resp.Status,
			Location:    redactedLoc,
			DurationMs:  hopDur,
			CrossOrigin: crossOrigin,
			Downgrade:   downgrade,
		})

		nextStr := nextURL.String()
		if seen[nextStr] {
			stage.RedirectLoop = true
			stage.Status = diag.StatusFail
			stage.ErrorKind = "redirect_loop"
			stage.Error = fmt.Sprintf("redirect loop detected at %s", redactedLoc)
			stage.Hops = hops
			stage.DurationMs = elapsedMs(start)
			return stage, timings
		}
		if len(hops) >= maxHops {
			stage.Status = diag.StatusFail
			stage.ErrorKind = "max_redirects"
			stage.Error = fmt.Sprintf("exceeded max redirects (%d)", maxHops)
			stage.Hops = hops
			stage.DurationMs = elapsedMs(start)
			return stage, timings
		}

		seen[nextStr] = true
		curURL = nextURL
	}

	defer func() { _ = finalResp.Body.Close() }()

	transferStart := time.Now()
	bodySnippet, totalRead := readBoundedBody(finalResp.Body, maxInspectBodyBytes)
	if !firstByteAt.IsZero() {
		timings.Transfer = float64(time.Since(firstByteAt).Microseconds()) / 1000.0
	} else {
		timings.Transfer = elapsedMs(transferStart)
	}

	finalRedacted, _ := redact.URL(curURL.String())
	stage.FinalURL = finalRedacted
	stage.StatusCode = finalResp.StatusCode
	stage.HTTPStatus = finalResp.Status
	stage.Protocol = finalResp.Proto
	stage.Hops = hops
	stage.Headers = redact.Headers(finalResp.Header)
	stage.ContentType = finalResp.Header.Get("Content-Type")
	stage.BodyBytes = totalRead
	altSvc := strings.Join(finalResp.Header.Values("Alt-Svc"), ", ")
	if altSvc != "" {
		stage.AltSvc = altSvc
		stage.HTTP3Advertised = advertisesHTTP3(altSvc)
	}

	if finalResp.StatusCode == http.StatusBadRequest && strings.EqualFold(curURL.Scheme, "http") {
		if strings.Contains(strings.ToLower(string(bodySnippet)), "plain http request was sent to https port") {
			stage.PlainHTTPOnHTTPSPort = true
			stage.Status = diag.StatusFail
			stage.ErrorKind = "plain_http_on_https_port"
			stage.Error = "HTTP 400: plain HTTP request was sent to an HTTPS port"
			stage.DurationMs = elapsedMs(start)
			return stage, timings
		}
	}

	if finalResp.StatusCode == http.StatusBadRequest && tlsStage != nil {
		requested, sent, cas := tlsStage.ClientCertRequested, tlsStage.ClientCertSent, tlsStage.AcceptableCAs
		if tlsSession != nil {
			sReq, sSent, sCas := tlsSession.snapshot()
			if sReq {
				requested, sent, cas = sReq, sSent, sCas
			}
		}
		lowerBody := strings.ToLower(string(bodySnippet))
		if requested && !sent && (strings.Contains(lowerBody, "no required ssl certificate was sent") || strings.Contains(lowerBody, "ssl certificate error")) {
			tlsStage.Status = diag.StatusFail
			tlsStage.Verified = false
			tlsStage.ClientCertRequested = true
			tlsStage.AcceptableCAs = cas
			tlsStage.ErrorKind = "mtls_required"
			tlsStage.Error = "server rejected missing client certificate (HTTP 400)"

			stage.Status = diag.StatusFail
			stage.ErrorKind = "mtls_http_rejected"
			stage.Error = fmt.Sprintf("HTTP %d (%s): missing client certificate", finalResp.StatusCode, finalResp.Status)
			stage.DurationMs = elapsedMs(start)
			return stage, timings
		}
	}

	if finalResp.StatusCode >= 400 {
		stage.Status = diag.StatusFail
		stage.ErrorKind = "http_status_error"
		stage.Error = fmt.Sprintf("HTTP %d (%s)", finalResp.StatusCode, finalResp.Status)
	}

	stage.DurationMs = elapsedMs(start)
	return stage, timings
}

func buildDiagnosticHTTPClient(
	t *target.Target,
	tcpTarget *TCPTarget,
	proxy *ProxyDecision,
	tlsSession *tlsProbeSession,
	opts Options,
) *http.Client {
	transport := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
	}

	var tlsCfg *tls.Config
	if tlsSession != nil && tlsSession.config != nil {
		tlsCfg = tlsSession.config.Clone()
	} else {
		tlsCfg = &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // Diagnostic client matches probed TLS parameters.
			MinVersion:         tls.VersionTLS10,
			NextProtos:         []string{"h2", "http/1.1"},
		}
	}
	transport.TLSClientConfig = tlsCfg

	if t.Scheme == "https" && tlsSession != nil && tlsSession.hasPreHandshakedConn() {
		initialHostPort := t.HostPort
		transport.Proxy = nil
		transport.DialTLSContext = func(dCtx context.Context, _, addr string) (net.Conn, error) {
			if addr == initialHostPort {
				if reused := tlsSession.takeConn(); reused != nil {
					return reused, nil
				}
			}
			var rawConn net.Conn
			var err error
			if proxy != nil && proxy.Active {
				proxyAddr := net.JoinHostPort(proxy.ParsedURL.Hostname(), defaultPortForProxy(proxy.ParsedURL))
				if proxy.IsSOCKS5() {
					rawConn, err = dialSOCKS5(dCtx, proxyAddr, proxy, addr, opts.DialContext)
				} else {
					rawConn, _, _, err = dialTunnel(dCtx, proxyAddr, proxy, addr, opts.DialContext)
				}
			} else if tcpTarget != nil && !tcpTarget.ViaProxy && tcpTarget.ConnectAddr != "" && addr == initialHostPort {
				rawConn, err = opts.DialContext(dCtx, "tcp", tcpTarget.ConnectAddr)
			} else {
				rawConn, err = opts.DialContext(dCtx, "tcp", addr)
			}
			if err != nil {
				return nil, err
			}
			cfg := tlsCfg.Clone()
			if cfg.ServerName == "" && addr != initialHostPort {
				host, _, splitErr := net.SplitHostPort(addr)
				if splitErr == nil && net.ParseIP(host) == nil {
					cfg.ServerName = host
				}
			}
			tc := tls.Client(rawConn, cfg)
			if err := tc.HandshakeContext(dCtx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return tc, nil
		}
		_ = http2.ConfigureTransport(transport)
	} else {
		if proxy != nil && proxy.Active && proxy.ParsedURL != nil && !proxy.IsSOCKS5() {
			proxyURL := proxy.ParsedURL
			transport.Proxy = func(_ *http.Request) (*url.URL, error) {
				return proxyURL, nil
			}
		} else {
			transport.Proxy = nil
		}

		if proxy != nil && proxy.Active && proxy.IsSOCKS5() && tcpTarget != nil {
			proxyAddr := tcpTarget.ConnectAddr
			proxyDec := proxy
			transport.DialContext = func(dCtx context.Context, _, addr string) (net.Conn, error) {
				return dialSOCKS5(dCtx, proxyAddr, proxyDec, addr, opts.DialContext)
			}
		} else if tcpTarget != nil && !tcpTarget.ViaProxy && tcpTarget.ConnectAddr != "" {
			initialHostPort := t.HostPort
			connectAddr := tcpTarget.ConnectAddr
			transport.DialContext = func(dCtx context.Context, network, addr string) (net.Conn, error) {
				if addr == initialHostPort {
					if c := tcpTarget.TakeConn(); c != nil {
						return c, nil
					}
					return opts.DialContext(dCtx, network, connectAddr)
				}
				return opts.DialContext(dCtx, network, addr)
			}
		} else {
			transport.DialContext = opts.DialContext
		}
	}

	return &http.Client{
		Transport: transport,
		Timeout:   opts.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func parseRequestHeaders(raw []string) (http.Header, bool) {
	h := http.Header{}
	hasAuth := false
	for _, line := range raw {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if k == "" {
			continue
		}
		h.Add(k, v)
		if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") {
			hasAuth = true
		}
	}
	return h, hasAuth
}

func applyHeaders(dst, src http.Header, stripAuth bool) {
	for k, vals := range src {
		if stripAuth && (strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie")) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func readBoundedBody(r io.Reader, limit int64) ([]byte, int64) {
	limited := io.LimitReader(r, limit)
	snippet, _ := io.ReadAll(limited)
	rest, _ := io.Copy(io.Discard, r)
	return snippet, int64(len(snippet)) + rest
}

func isRedirectStatus(code int) bool {
	return code == http.StatusMovedPermanently ||
		code == http.StatusFound ||
		code == http.StatusSeeOther ||
		code == http.StatusTemporaryRedirect ||
		code == http.StatusPermanentRedirect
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

package probe

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/redact"
	"github.com/GBerghoff/whyhttps/internal/target"
)

// RunCORS simulates a browser CORS OPTIONS preflight request and checks Fetch rules.
func RunCORS(
	ctx context.Context,
	t *target.Target,
	tcpTarget *TCPTarget,
	proxy *ProxyDecision,
	tlsSession *tlsProbeSession,
	opts Options,
) *diag.CORSStage {
	opts = opts.withDefaults()
	if strings.TrimSpace(opts.Origin) == "" {
		return nil
	}

	start := time.Now()
	reqMethod := strings.ToUpper(strings.TrimSpace(opts.CORSMethod))
	if reqMethod == "" {
		reqMethod = http.MethodGet
	}

	reqHeaders := normalizeHeaderNames(opts.CORSHeaders)
	stage := &diag.CORSStage{
		Enabled:        true,
		Status:         diag.StatusOK,
		Origin:         strings.TrimSpace(opts.Origin),
		RequestMethod:  reqMethod,
		RequestHeaders: reqHeaders,
		Credentials:    opts.CORSCredentials,
	}

	client := buildDiagnosticHTTPClient(t, tcpTarget, proxy, tlsSession, opts)
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodOptions, t.URL, nil)
	if err != nil {
		stage.Status = diag.StatusFail
		stage.FailureCode = "cors_request_error"
		stage.FailureReason = err.Error()
		stage.Error = err.Error()
		stage.DurationMs = elapsedMs(start)
		return stage
	}

	req.Header.Set("User-Agent", "whyhttps/0.1")
	req.Header.Set("Origin", stage.Origin)
	req.Header.Set("Access-Control-Request-Method", reqMethod)
	if len(reqHeaders) > 0 {
		req.Header.Set("Access-Control-Request-Headers", strings.Join(reqHeaders, ", "))
	}

	resp, err := client.Do(req)
	if err != nil {
		stage.Status = diag.StatusFail
		stage.FailureCode = "cors_preflight_network_error"
		stage.FailureReason = err.Error()
		stage.Error = err.Error()
		stage.DurationMs = elapsedMs(start)
		return stage
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	stage.DurationMs = elapsedMs(start)
	stage.StatusCode = resp.StatusCode
	stage.AllowOrigin = redact.SanitizeTerminal(resp.Header.Get("Access-Control-Allow-Origin"))
	stage.AllowMethods = redact.SanitizeTerminal(resp.Header.Get("Access-Control-Allow-Methods"))
	stage.AllowHeaders = redact.SanitizeTerminal(resp.Header.Get("Access-Control-Allow-Headers"))
	stage.AllowCredentials = redact.SanitizeTerminal(resp.Header.Get("Access-Control-Allow-Credentials"))
	stage.Vary = redact.SanitizeTerminal(strings.Join(resp.Header.Values("Vary"), ", "))

	evaluateCORS(stage, opts.CORSCredentials)
	return stage
}

func evaluateCORS(stage *diag.CORSStage, credentialsRequested bool) {
	if isRedirectStatus(stage.StatusCode) {
		stage.Status = diag.StatusFail
		stage.FailureCode = "cors_preflight_redirect"
		stage.FailureReason = "CORS preflight OPTIONS request returned a redirect; browsers fail preflight on 3xx responses."
		return
	}
	if stage.StatusCode < 200 || stage.StatusCode >= 300 {
		stage.Status = diag.StatusFail
		stage.FailureCode = "cors_preflight_status"
		stage.FailureReason = "CORS preflight OPTIONS request returned a non-2xx HTTP status."
		return
	}
	if stage.AllowOrigin == "" {
		stage.Status = diag.StatusFail
		stage.FailureCode = "cors_missing_acao"
		stage.FailureReason = "Response is missing the Access-Control-Allow-Origin header."
		return
	}
	if stage.AllowOrigin == "*" && (credentialsRequested || strings.EqualFold(stage.AllowCredentials, "true")) {
		stage.Status = diag.StatusFail
		stage.FailureCode = "cors_wildcard_with_credentials"
		stage.FailureReason = "Access-Control-Allow-Origin cannot be '*' when credentials are used (Access-Control-Allow-Credentials: true)."
		return
	}
	if stage.AllowOrigin != "*" && stage.AllowOrigin != stage.Origin {
		stage.Status = diag.StatusFail
		stage.FailureCode = "cors_origin_mismatch"
		stage.FailureReason = "Access-Control-Allow-Origin does not match the requested Origin."
		return
	}
	if credentialsRequested && !strings.EqualFold(stage.AllowCredentials, "true") {
		stage.Status = diag.StatusFail
		stage.FailureCode = "cors_missing_acac"
		stage.FailureReason = "Credentials were requested, but Access-Control-Allow-Credentials is not 'true'."
		return
	}

	effectiveCreds := credentialsRequested || strings.EqualFold(stage.AllowCredentials, "true")
	if !methodAllowed(stage.RequestMethod, stage.AllowMethods, effectiveCreds) {
		stage.Status = diag.StatusFail
		stage.FailureCode = "cors_method_not_allowed"
		stage.FailureReason = "Requested method is not listed in Access-Control-Allow-Methods."
		return
	}

	if !headersAllowed(stage.RequestHeaders, stage.AllowHeaders, effectiveCreds) {
		stage.Status = diag.StatusFail
		stage.FailureCode = "cors_header_not_allowed"
		stage.FailureReason = "One or more requested headers are not permitted by Access-Control-Allow-Headers."
		return
	}

	stage.Passed = true
}

func methodAllowed(reqMethod, allowMethods string, credentials bool) bool {
	if isCORSafeListedMethod(reqMethod) && allowMethods == "" {
		return true
	}
	for _, token := range splitCSV(allowMethods) {
		if token == "*" && !credentials {
			return true
		}
		if token == reqMethod {
			return true
		}
	}
	return false
}

func headersAllowed(reqHeaders []string, allowHeaders string, credentials bool) bool {
	if len(reqHeaders) == 0 {
		return true
	}
	allowed := splitCSV(allowHeaders)
	hasWildcard := false
	for _, h := range allowed {
		if h == "*" && !credentials {
			hasWildcard = true
			break
		}
	}

	for _, req := range reqHeaders {
		if strings.EqualFold(req, "authorization") {
			// Fetch requires Authorization to be listed explicitly; '*' never matches it.
			if !containsFold(allowed, req) {
				return false
			}
			continue
		}
		if hasWildcard {
			continue
		}
		if !containsFold(allowed, req) {
			return false
		}
	}
	return true
}

func isCORSafeListedMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodPost
}

func normalizeHeaderNames(raw []string) []string {
	var out []string
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			trimmed := strings.ToLower(strings.TrimSpace(part))
			if trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func splitCSV(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func containsFold(items []string, target string) bool {
	for _, item := range items {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

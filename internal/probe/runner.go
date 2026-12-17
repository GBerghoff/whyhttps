package probe

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/redact"
	"github.com/GBerghoff/whyhttps/internal/target"
)

// Run probes rawTarget across all stages and returns a Report.
func Run(ctx context.Context, rawTarget string, opts Options) *diag.Report {
	opts = opts.withDefaults()
	totalStart := time.Now()

	t, err := target.ParseWithStartTLS(rawTarget, opts.SNI, opts.StartTLS)
	if err != nil {
		safeRaw, _ := redact.URL(redact.SanitizeTerminal(strings.TrimSpace(rawTarget)))
		rep := &diag.Report{
			SchemaVersion: diag.SchemaVersion,
			Target:        diag.TargetSummary{Raw: safeRaw},
			Verdict:       diag.VerdictFail,
			ExitCode:      diag.ExitUsage,
			RootCauseCode: "invalid_target",
			RootCause:     err.Error(),
			Remediation:   "Provide a valid HTTP/HTTPS or STARTTLS target (for example: whyhttps https://example.com or whyhttps smtp://mail.example.com).",
			Warnings:      []diag.Warning{},
		}
		diag.Synthesize(rep)
		return rep
	}

	if opts.RootCAs == nil && (t.UsesTLS() || t.IsHTTP()) {
		go prewarmSystemCertPool()
	}

	rep := &diag.Report{
		SchemaVersion:     diag.SchemaVersion,
		WarnDays:          opts.WarnDays,
		DisableExpiryWarn: opts.DisableExpiryWarn,
		Target: diag.TargetSummary{
			Raw:           t.Raw,
			URL:           t.RedactedURL,
			Scheme:        t.Scheme,
			StartTLS:      t.StartTLS,
			Host:          t.Host,
			Port:          t.Port,
			SNI:           t.SNI,
			IsIP:          t.IsIP,
			SchemeAssumed: t.SchemeAssumed,
		},
		Warnings: []diag.Warning{},
	}

	envStage, proxy := RunEnv(t, opts)
	rep.Stages.Env = envStage

	dnsStage, tcpStage, tcpTarget := RunDNSAndTCP(ctx, t, proxy, opts)
	defer tcpTarget.Close()
	rep.Stages.DNS = dnsStage
	rep.Stages.TCP = tcpStage
	rep.TimingsMs.DNS = dnsStage.DurationMs
	rep.TimingsMs.TCP = tcpStage.DurationMs

	if dnsStage.Status == diag.StatusFail || tcpStage.Status == diag.StatusFail {
		if opts.CheckHTTP3 && t.IsHTTP() && t.Scheme == "https" && dnsStage.Status != diag.StatusFail && (proxy == nil || !proxy.Active) {
			h3Stage := RunHTTP3(ctx, t, dnsStage, tcpTarget, proxy, opts)
			rep.Stages.HTTP3 = h3Stage
			rep.TimingsMs.HTTP3 = h3Stage.DurationMs
		}
		rep.TimingsMs.Total = elapsedMs(totalStart)
		diag.Synthesize(rep)
		return rep
	}

	// Run --http3 over QUIC/UDP concurrently with TCP TLS + HTTP so it adds ~0ms wall-clock delay.
	var (
		h3Stage *diag.HTTP3Stage
		h3WG    sync.WaitGroup
	)
	if opts.CheckHTTP3 && t.IsHTTP() && t.Scheme == "https" {
		h3WG.Add(1)
		go func() {
			defer h3WG.Done()
			h3Stage = RunHTTP3(ctx, t, dnsStage, tcpTarget, proxy, opts)
		}()
	}
	finishWithHTTP3 := func() *diag.Report {
		h3WG.Wait()
		if h3Stage != nil {
			rep.Stages.HTTP3 = h3Stage
			rep.TimingsMs.HTTP3 = h3Stage.DurationMs
		}
		rep.TimingsMs.Total = elapsedMs(totalStart)
		diag.Synthesize(rep)
		return rep
	}

	tlsStage, tlsSession := RunTLS(ctx, t, tcpTarget, proxy, opts)
	defer tlsSession.Close()
	rep.Stages.TLS = tlsStage
	rep.TimingsMs.TLS = tlsStage.DurationMs

	if t.StartTLS != "" {
		rep.Stages.HTTP = &diag.HTTPStage{
			Status:     diag.StatusSkip,
			Skipped:    true,
			SkipReason: "STARTTLS non-HTTP protocol (" + t.StartTLS + ")",
		}
		return finishWithHTTP3()
	}

	// Only skip HTTP if TLS handshake failed completely (not when handshake succeeded with cert verification issues).
	handshakeAborted := t.Scheme == "https" && (tlsStage.ErrorKind == "mtls_required" ||
		tlsStage.ErrorKind == "tls_not_https" ||
		tlsStage.ErrorKind == "tls_handshake_failed" ||
		tlsStage.ErrorKind == "client_cert_load_failed" ||
		tlsStage.ErrorKind == "ca_load_failed" ||
		tlsStage.ErrorKind == "tls_no_certificates" ||
		tlsStage.ErrorKind == "starttls_not_supported" ||
		tlsStage.ErrorKind == "starttls_failed" ||
		stringsHasPrefix(tlsStage.ErrorKind, "tcp_"))

	if handshakeAborted {
		rep.Stages.HTTP = &diag.HTTPStage{
			Status:     diag.StatusSkip,
			Skipped:    true,
			SkipReason: "TLS handshake did not complete",
		}
		return finishWithHTTP3()
	}

	httpStage, httpTimings := RunHTTP(ctx, t, tcpTarget, proxy, tlsStage, tlsSession, opts)
	rep.Stages.HTTP = httpStage
	if rep.TimingsMs.TLS == 0 && tlsStage != nil && !tlsStage.Skipped && tlsStage.DurationMs > 0 {
		rep.TimingsMs.TLS = tlsStage.DurationMs
	}
	rep.TimingsMs.TTFB = httpTimings.TTFB
	rep.TimingsMs.Transfer = httpTimings.Transfer

	if opts.Origin != "" && (tlsStage == nil || tlsStage.ErrorKind != "mtls_required") {
		rep.Stages.CORS = RunCORS(ctx, t, tcpTarget, proxy, tlsSession, opts)
	}

	return finishWithHTTP3()
}

func stringsHasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

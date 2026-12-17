package probe

import (
	"context"
	"time"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/target"
)

// Run executes the complete diagnostic pipeline for rawTarget and returns a synthesized Report.
func Run(ctx context.Context, rawTarget string, opts Options) *diag.Report {
	opts = opts.withDefaults()
	totalStart := time.Now()

	t, err := target.Parse(rawTarget, opts.SNI)
	if err != nil {
		rep := &diag.Report{
			SchemaVersion: diag.SchemaVersion,
			Target:        diag.TargetSummary{Raw: rawTarget},
			Verdict:       diag.VerdictFail,
			ExitCode:      diag.ExitUsage,
			RootCauseCode: "invalid_target",
			RootCause:     err.Error(),
			Remediation:   "Provide a valid HTTP/HTTPS URL, hostname, or IP[:port] (for example: whyhttps https://example.com).",
			Warnings:      []diag.Warning{},
		}
		diag.Synthesize(rep)
		return rep
	}

	rep := &diag.Report{
		SchemaVersion: diag.SchemaVersion,
		WarnDays:      opts.WarnDays,
		Target: diag.TargetSummary{
			Raw:           t.Raw,
			URL:           t.RedactedURL,
			Scheme:        t.Scheme,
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
		rep.TimingsMs.Total = elapsedMs(totalStart)
		diag.Synthesize(rep)
		return rep
	}

	tlsStage, tlsSession := RunTLS(ctx, t, tcpTarget, proxy, opts)
	defer tlsSession.Close()
	rep.Stages.TLS = tlsStage
	rep.TimingsMs.TLS = tlsStage.DurationMs

	// Only skip HTTP if TLS handshake failed completely (not when handshake succeeded with cert verification issues).
	handshakeAborted := t.Scheme == "https" && (tlsStage.ErrorKind == "mtls_required" ||
		tlsStage.ErrorKind == "tls_not_https" ||
		tlsStage.ErrorKind == "tls_handshake_failed" ||
		tlsStage.ErrorKind == "client_cert_load_failed" ||
		tlsStage.ErrorKind == "ca_load_failed" ||
		tlsStage.ErrorKind == "tls_no_certificates" ||
		stringsHasPrefix(tlsStage.ErrorKind, "tcp_"))

	if handshakeAborted {
		rep.Stages.HTTP = &diag.HTTPStage{
			Status:     diag.StatusSkip,
			Skipped:    true,
			SkipReason: "TLS handshake did not complete",
		}
		rep.TimingsMs.Total = elapsedMs(totalStart)
		diag.Synthesize(rep)
		return rep
	}

	httpStage, httpTimings := RunHTTP(ctx, t, tcpTarget, proxy, tlsStage, tlsSession, opts)
	rep.Stages.HTTP = httpStage
	rep.TimingsMs.TTFB = httpTimings.TTFB
	rep.TimingsMs.Transfer = httpTimings.Transfer

	if opts.Origin != "" && (tlsStage == nil || tlsStage.ErrorKind != "mtls_required") {
		rep.Stages.CORS = RunCORS(ctx, t, tcpTarget, proxy, tlsSession, opts)
	}

	rep.TimingsMs.Total = elapsedMs(totalStart)
	diag.Synthesize(rep)
	return rep
}

func stringsHasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

package render

import (
	"fmt"
	"strings"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/ui"
)

// RenderShort formats a compact 4-5 line causal verdict for quick terminal checks.
func RenderShort(r *diag.Report, noColor bool) string {
	if r == nil {
		return ""
	}
	th := ui.NewTheme(noColor)
	var b strings.Builder

	targetLabel := r.Target.URL
	if targetLabel == "" {
		targetLabel = r.Target.Raw
	}

	fmt.Fprintf(&b, "target:  %s\n", targetLabel)
	fmt.Fprintf(&b, "verdict: %s (%s)\n", formatVerdictBadge(r.Verdict, r.ExitCode, th), r.RootCauseCode)
	fmt.Fprintf(&b, "cause:   %s\n", r.RootCause)
	if r.ExitCode != diag.ExitOK && r.Remediation != "" {
		fmt.Fprintf(&b, "fix:     %s\n", r.Remediation)
	}
	if r.TimingsMs.HTTP3 > 0 {
		fmt.Fprintf(&b, "timings: dns=%.1fms tcp=%.1fms tls=%.1fms ttfb=%.1fms http3=%.1fms total=%.1fms\n",
			r.TimingsMs.DNS, r.TimingsMs.TCP, r.TimingsMs.TLS, r.TimingsMs.TTFB, r.TimingsMs.HTTP3, r.TimingsMs.Total)
	} else {
		fmt.Fprintf(&b, "timings: dns=%.1fms tcp=%.1fms tls=%.1fms ttfb=%.1fms total=%.1fms\n",
			r.TimingsMs.DNS, r.TimingsMs.TCP, r.TimingsMs.TLS, r.TimingsMs.TTFB, r.TimingsMs.Total)
	}

	return b.String()
}

// RenderBatchShort renders one compact summary line per target in a batch run.
func RenderBatchShort(batch *diag.BatchReport, noColor bool) string {
	if batch == nil {
		return ""
	}
	th := ui.NewTheme(noColor)
	var b strings.Builder
	for _, r := range batch.Results {
		if r == nil {
			continue
		}
		targetLabel := r.Target.URL
		if targetLabel == "" {
			targetLabel = r.Target.Raw
		}
		fmt.Fprintf(&b, "%s  %s (%s) %.1fms\n",
			formatVerdictBadge(r.Verdict, r.ExitCode, th), targetLabel, r.RootCauseCode, r.TimingsMs.Total)
	}
	return b.String()
}

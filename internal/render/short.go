package render

import (
	"fmt"
	"strings"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/ui"
)

// RenderShort formats a compact summary for terminal and AI agent checks.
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
	if r.Stages.HTTP != nil && len(r.Stages.HTTP.Hops) > 0 && r.Stages.HTTP.FinalURL != "" && r.Stages.HTTP.FinalURL != targetLabel {
		fmt.Fprintf(&b, "final:   %s (%d redirect(s))\n", r.Stages.HTTP.FinalURL, len(r.Stages.HTTP.Hops))
	}
	fmt.Fprintf(&b, "verdict: %s (%s)\n", formatVerdictBadge(r.Verdict, r.ExitCode, th), r.RootCauseCode)
	fmt.Fprintf(&b, "cause:   %s\n", r.RootCause)
	if r.ExitCode != diag.ExitOK && r.Remediation != "" {
		fmt.Fprintf(&b, "fix:     %s\n", r.Remediation)
	}
	if len(r.Warnings) > 1 {
		codes := make([]string, 0, len(r.Warnings))
		for _, w := range r.Warnings {
			codes = append(codes, w.Code)
		}
		fmt.Fprintf(&b, "warns:   %s\n", strings.Join(codes, ", "))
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

// RenderCompareShort formats a compact diff summary showing only verdicts and changed fields.
func RenderCompareShort(cmp *diag.CompareReport, noColor bool) string {
	if cmp == nil || cmp.Primary == nil || cmp.Secondary == nil {
		return ""
	}
	th := ui.NewTheme(noColor)
	var b strings.Builder
	pLabel := firstNonEmptyShort(cmp.Primary.Target.URL, cmp.Primary.Target.Raw)
	sLabel := firstNonEmptyShort(cmp.Secondary.Target.URL, cmp.Secondary.Target.Raw)
	fmt.Fprintf(&b, "primary:   %s %s (%s)\n",
		pLabel, formatVerdictBadge(cmp.Primary.Verdict, cmp.Primary.ExitCode, th), cmp.Primary.RootCauseCode)
	fmt.Fprintf(&b, "secondary: %s %s (%s)\n",
		sLabel, formatVerdictBadge(cmp.Secondary.Verdict, cmp.Secondary.ExitCode, th), cmp.Secondary.RootCauseCode)

	changed := 0
	for _, d := range cmp.Differences {
		if !d.Changed {
			continue
		}
		changed++
		fmt.Fprintf(&b, "diff:      %s: %s != %s\n", d.Field, d.Primary, d.Secondary)
	}
	if changed == 0 {
		b.WriteString("diff:      no differences\n")
	}
	return b.String()
}

func firstNonEmptyShort(a, b string) string {
	if a != "" {
		return a
	}
	return b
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

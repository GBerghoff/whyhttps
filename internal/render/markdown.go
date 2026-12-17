package render

import (
	"fmt"
	"strings"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

// RenderMarkdown formats a single diagnostic report as GitHub-flavored Markdown.
func RenderMarkdown(r *diag.Report) string {
	if r == nil {
		return ""
	}
	var b strings.Builder

	targetLabel := firstNonEmptyStr(r.Target.URL, r.Target.Raw)
	fmt.Fprintf(&b, "## whyhttps: `%s`\n\n", targetLabel)
	fmt.Fprintf(&b, "**Verdict:** `%s` (exit `%d`, `%s`)\n\n", strings.ToUpper(r.Verdict), r.ExitCode, r.RootCauseCode)
	fmt.Fprintf(&b, "- **Cause:** %s\n", r.RootCause)
	if r.Remediation != "" && (r.ExitCode != diag.ExitOK || r.Remediation != "None required.") {
		fmt.Fprintf(&b, "- **Fix:** %s\n", r.Remediation)
	}

	writeMDStagesTable(&b, r.Stages)
	writeMDCertChain(&b, r.Stages.TLS)
	writeMDTimings(&b, r.TimingsMs)
	writeMDWarnings(&b, r.Warnings)

	return b.String()
}

func writeMDStagesTable(b *strings.Builder, s diag.Stages) {
	b.WriteString("\n### Stages\n\n")
	b.WriteString("| Stage | Status | Details |\n")
	b.WriteString("|---|---|---|\n")
	if s.Env != nil {
		fmt.Fprintf(b, "| Env | `%s` | %s |\n", s.Env.Status, mdCell(mdEnvDetail(s.Env)))
	}
	if s.DNS != nil {
		fmt.Fprintf(b, "| DNS | `%s` | %s |\n", s.DNS.Status, mdCell(mdDNSDetail(s.DNS)))
	}
	if s.TCP != nil {
		fmt.Fprintf(b, "| TCP | `%s` | %s |\n", s.TCP.Status, mdCell(mdTCPDetail(s.TCP)))
	}
	if s.TLS != nil {
		fmt.Fprintf(b, "| TLS | `%s` | %s |\n", s.TLS.Status, mdCell(mdTLSDetail(s.TLS)))
	}
	if s.HTTP != nil {
		fmt.Fprintf(b, "| HTTP | `%s` | %s |\n", s.HTTP.Status, mdCell(mdHTTPDetail(s.HTTP)))
	}
	if s.HTTP3 != nil && s.HTTP3.Enabled {
		fmt.Fprintf(b, "| HTTP/3 | `%s` | %s |\n", s.HTTP3.Status, mdCell(mdHTTP3Detail(s.HTTP3)))
	}
	if s.CORS != nil && s.CORS.Enabled {
		fmt.Fprintf(b, "| CORS | `%s` | %s |\n", s.CORS.Status, mdCell(mdCORSDetail(s.CORS)))
	}
}

func mdEnvDetail(env *diag.EnvStage) string {
	detail := "proxy: none"
	if env.ProxyActive {
		detail = fmt.Sprintf("proxy: `%s` (%s)", env.ProxyURL, env.ProxyEnvVar)
	} else if env.NoProxyMatched {
		detail = fmt.Sprintf("bypassed by `NO_PROXY` (`%s`)", env.NoProxyRule)
	}
	if len(env.HostsMatches) > 0 {
		detail += fmt.Sprintf("; hosts override: `%s -> %s`", env.HostsMatches[0].Host, env.HostsMatches[0].IP)
	}
	return detail
}

func mdDNSDetail(d *diag.DNSStage) string {
	if d.Status == diag.StatusFail {
		return fmt.Sprintf("%s: %s", d.ErrorKind, d.Error)
	}
	ips := make([]string, 0, len(d.IPv4)+len(d.IPv6))
	ips = append(ips, d.IPv4...)
	ips = append(ips, d.IPv6...)
	if len(ips) > 0 {
		return strings.Join(ips, ", ")
	}
	return d.SkipReason
}

func mdTCPDetail(tcp *diag.TCPStage) string {
	if tcp.Status == diag.StatusFail {
		return fmt.Sprintf("%s: %s", tcp.ErrorKind, tcp.Error)
	}
	if tcp.ConnectedIP == "" {
		return "-"
	}
	detail := fmt.Sprintf("%s (%s)", tcp.ConnectedIP, tcp.ConnectedFamily)
	if tcp.IPv6Blackhole {
		detail += "; IPv6 blackhole"
	}
	return detail
}

func mdTLSDetail(tls *diag.TLSStage) string {
	detail := tls.SkipReason
	if tls.StartTLSProtocol != "" {
		if detail != "" {
			detail = "STARTTLS=" + tls.StartTLSProtocol + "; " + detail
		} else {
			detail = "STARTTLS=" + tls.StartTLSProtocol
		}
	}
	if tls.Skipped {
		return detail
	}
	if tls.Version != "" {
		alpn := orNone(tls.ALPN)
		if tls.ALPN == "" && tls.StartTLSProtocol != "" {
			alpn = "none"
		}
		verStr := fmt.Sprintf("%s (%s, verified=%v)", tls.Version, alpn, tls.Verified)
		if tls.StartTLSProtocol != "" {
			detail = "STARTTLS=" + tls.StartTLSProtocol + "; " + verStr
		} else {
			detail = verStr
		}
	}
	if tls.ErrorKind != "" {
		detail += "; " + tls.ErrorKind
	}
	if tls.OCSP != nil && tls.OCSP.Checked {
		method := strings.ToUpper(tls.OCSP.Method)
		if method == "" {
			method = "OCSP"
		}
		detail += "; " + method + "=" + tls.OCSP.Status
	}
	if tls.CorporateMITM != nil && tls.CorporateMITM.Detected {
		detail += fmt.Sprintf("; corporate MITM (%s, trusted=%v)", tls.CorporateMITM.Vendor, tls.CorporateMITM.Trusted)
	}
	return detail
}

func mdHTTPDetail(h *diag.HTTPStage) string {
	if h.Skipped {
		return h.SkipReason
	}
	if h.StatusCode > 0 {
		detail := fmt.Sprintf("%s (%s)", h.HTTPStatus, h.Protocol)
		if h.ProbedInsecure {
			detail += " [probed insecure]"
		}
		if h.WAFDetected {
			detail += "; WAF=" + h.WAFVendor
		}
		if h.HTTP3Advertised {
			detail += "; Alt-Svc h3 advertised"
		}
		return detail
	}
	if h.ErrorKind != "" {
		return fmt.Sprintf("%s: %s", h.ErrorKind, h.Error)
	}
	return h.SkipReason
}

func mdHTTP3Detail(h3 *diag.HTTP3Stage) string {
	if h3.Skipped {
		return h3.SkipReason
	}
	if h3.StatusCode > 0 {
		return fmt.Sprintf("%s (%s, alpn=%s, quic=%.1fms)", h3.HTTPStatus, h3.Protocol, h3.ALPN, h3.QUICMs)
	}
	if h3.ErrorKind != "" {
		return fmt.Sprintf("%s: %s", h3.ErrorKind, h3.Error)
	}
	return h3.SkipReason
}

func mdCORSDetail(c *diag.CORSStage) string {
	if !c.Passed {
		return fmt.Sprintf("%s: %s", c.FailureCode, c.FailureReason)
	}
	return fmt.Sprintf("HTTP %d, ACAO=`%s`", c.StatusCode, c.AllowOrigin)
}

func writeMDCertChain(b *strings.Builder, tls *diag.TLSStage) {
	if tls == nil || len(tls.Certificates) == 0 {
		return
	}
	b.WriteString("\n### Certificate Chain\n\n")
	b.WriteString("| # | Role | Subject | Issuer | Expires |\n")
	b.WriteString("|---|---|---|---|---|\n")
	for _, c := range tls.Certificates {
		name := firstNonEmptyStr(c.CommonName, c.Subject)
		exp := fmt.Sprintf("%s (%dd)", c.NotAfter.UTC().Format("2006-01-02"), c.DaysRemaining)
		fmt.Fprintf(b, "| %d | %s | `%s` | `%s` | %s |\n", c.Index, c.Role, mdCell(name), mdCell(c.Issuer), exp)
	}
}

func writeMDTimings(b *strings.Builder, t diag.TimingsMs) {
	b.WriteString("\n### Timings\n\n")
	if t.HTTP3 > 0 {
		b.WriteString("| DNS | TCP | TLS | TTFB | Transfer | HTTP/3 | Total |\n")
		b.WriteString("|---:|---:|---:|---:|---:|---:|---:|\n")
		fmt.Fprintf(b, "| %.1f ms | %.1f ms | %.1f ms | %.1f ms | %.1f ms | %.1f ms | %.1f ms |\n",
			t.DNS, t.TCP, t.TLS, t.TTFB, t.Transfer, t.HTTP3, t.Total)
		return
	}
	b.WriteString("| DNS | TCP | TLS | TTFB | Transfer | Total |\n")
	b.WriteString("|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(b, "| %.1f ms | %.1f ms | %.1f ms | %.1f ms | %.1f ms | %.1f ms |\n",
		t.DNS, t.TCP, t.TLS, t.TTFB, t.Transfer, t.Total)
}

func writeMDWarnings(b *strings.Builder, warnings []diag.Warning) {
	if len(warnings) == 0 {
		return
	}
	b.WriteString("\n### Warnings\n\n")
	for _, w := range warnings {
		fmt.Fprintf(b, "- `[%s]` %s\n", w.Stage, w.Message)
	}
}

// RenderCompareMarkdown formats a two-target comparison as Markdown.
func RenderCompareMarkdown(cmp *diag.CompareReport) string {
	if cmp == nil {
		return ""
	}
	var b strings.Builder
	pURL, sURL := "-", "-"
	if cmp.Primary != nil {
		pURL = firstNonEmptyStr(cmp.Primary.Target.URL, cmp.Primary.Target.Raw)
	}
	if cmp.Secondary != nil {
		sURL = firstNonEmptyStr(cmp.Secondary.Target.URL, cmp.Secondary.Target.Raw)
	}

	fmt.Fprintf(&b, "## whyhttps compare\n\n- **Primary:** `%s`\n- **Compare:** `%s`\n\n", pURL, sURL)
	b.WriteString("| Field | Primary | Compare | Changed |\n")
	b.WriteString("|---|---|---|---|\n")
	for _, d := range cmp.Differences {
		changed := ""
		if d.Changed {
			changed = "yes"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", mdCell(d.Field), mdCell(d.Primary), mdCell(d.Secondary), changed)
	}
	if cmp.Primary != nil && cmp.Primary.RootCause != "" {
		fmt.Fprintf(&b, "\n**Primary diagnosis:** %s\n", cmp.Primary.RootCause)
	}
	if cmp.Secondary != nil && cmp.Secondary.RootCause != "" {
		fmt.Fprintf(&b, "\n**Compare diagnosis:** %s\n", cmp.Secondary.RootCause)
	}
	return b.String()
}

// RenderBatchMarkdown formats a multi-target batch summary table in Markdown.
func RenderBatchMarkdown(batch *diag.BatchReport) string {
	if batch == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## whyhttps batch (%d target(s): %d ok, %d warn, %d fail)\n\n",
		batch.Total, batch.OK, batch.Warn, batch.Fail)
	b.WriteString("| Target | Verdict | Exit | Code | Total | Cause |\n")
	b.WriteString("|---|---|---:|---|---:|---|\n")
	for _, r := range batch.Results {
		if r == nil {
			continue
		}
		targetLabel := firstNonEmptyStr(r.Target.URL, r.Target.Raw)
		fmt.Fprintf(&b, "| `%s` | `%s` | %d | `%s` | %.1f ms | %s |\n",
			mdCell(targetLabel), strings.ToUpper(r.Verdict), r.ExitCode, mdCell(r.RootCauseCode), r.TimingsMs.Total, mdCell(r.RootCause))
	}
	return b.String()
}

func mdCell(s string) string {
	if s == "" {
		return "-"
	}
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "|", "\\|")
}

func orNone(s string) string {
	if s == "" {
		return "http/1.1"
	}
	return s
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return "-"
}

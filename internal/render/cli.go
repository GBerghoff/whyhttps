// Package render formats diagnostic reports for CLI, short, Markdown, and JSON consumers.
package render

import (
	"fmt"
	"sort"
	"strings"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/ui"
)

// RenderCLI formats a terminal diagnostic report.
func RenderCLI(r *diag.Report, noColor bool) string {
	if r == nil {
		return ""
	}
	th := ui.NewTheme(noColor)
	var b strings.Builder

	targetLabel := r.Target.URL
	if targetLabel == "" {
		targetLabel = r.Target.Raw
	}
	badge := formatVerdictBadge(r.Verdict, r.ExitCode, th)
	fmt.Fprintf(&b, "%s  %s  %s\n", th.Title.Render("whyhttps"), th.Value.Render(targetLabel), badge)

	b.WriteString("\n" + th.Header.Render("DIAGNOSIS") + "\n")
	fmt.Fprintf(&b, "  %s %s\n", th.Key.Render("cause"), th.Value.Render(r.RootCause))
	if r.RootCauseCode != "" {
		fmt.Fprintf(&b, "  %s %s\n", th.Key.Render("code"), th.Dim.Render(r.RootCauseCode))
	}
	if r.Remediation != "" && (r.ExitCode != diag.ExitOK || r.Remediation != "None required.") {
		fmt.Fprintf(&b, "  %s %s\n", th.Key.Render("fix"), th.Value.Render(r.Remediation))
	}

	b.WriteString("\n" + th.Header.Render("TIMINGS") + "\n")
	renderTimings(&b, r.TimingsMs, th)

	b.WriteString("\n" + th.Header.Render("STAGES") + "\n")
	if r.Stages.Env != nil {
		renderEnvStage(&b, r.Stages.Env, th)
	}
	if r.Stages.DNS != nil {
		renderDNSStage(&b, r.Stages.DNS, th)
	}
	if r.Stages.TCP != nil {
		renderTCPStage(&b, r.Stages.TCP, th)
	}
	if r.Stages.TLS != nil {
		renderTLSStage(&b, r.Stages.TLS, th)
	}
	if r.Stages.HTTP != nil {
		renderHTTPStage(&b, r.Stages.HTTP, th)
	}
	if r.Stages.HTTP3 != nil && r.Stages.HTTP3.Enabled {
		renderHTTP3Stage(&b, r.Stages.HTTP3, th)
	}
	if r.Stages.CORS != nil && r.Stages.CORS.Enabled {
		renderCORSStage(&b, r.Stages.CORS, th)
	}

	if len(r.Warnings) > 0 {
		b.WriteString("\n" + th.Header.Render("WARNINGS") + "\n")
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "  %s [%s] %s\n", th.Warn.Render("!"), w.Stage, w.Message)
		}
	}

	return b.String()
}

// RenderCompare formats a structured side-by-side diff of two targets.
func RenderCompare(cmp *diag.CompareReport, noColor bool) string {
	if cmp == nil {
		return ""
	}
	th := ui.NewTheme(noColor)
	var b strings.Builder

	pURL := ""
	if cmp.Primary != nil {
		pURL = cmp.Primary.Target.URL
		if pURL == "" {
			pURL = cmp.Primary.Target.Raw
		}
	}
	sURL := ""
	if cmp.Secondary != nil {
		sURL = cmp.Secondary.Target.URL
		if sURL == "" {
			sURL = cmp.Secondary.Target.Raw
		}
	}

	fmt.Fprintf(&b, "%s  %s vs %s\n\n", th.Title.Render("whyhttps compare"), th.Value.Render(pURL), th.Value.Render(sURL))
	fmt.Fprintf(&b, "  %-20s %-34s %-34s\n", "FIELD", "PRIMARY", "COMPARE")
	fmt.Fprintf(&b, "  %s\n", th.Divider.Render(strings.Repeat("-", 90)))
	for _, d := range cmp.Differences {
		marker := " "
		if d.Changed {
			marker = "*"
		}
		if d.Changed {
			fmt.Fprintf(&b, "%s %-20s %-34s %-34s\n", th.Warn.Render(marker), d.Field, truncate(d.Primary, 34), truncate(d.Secondary, 34))
		} else {
			fmt.Fprintf(&b, "%s %-20s %-34s %-34s\n", marker, th.Dim.Render(d.Field), truncate(d.Primary, 34), truncate(d.Secondary, 34))
		}
	}

	if cmp.Primary != nil && cmp.Primary.RootCause != "" {
		b.WriteString("\n" + th.Header.Render("PRIMARY DIAGNOSIS") + "\n")
		fmt.Fprintf(&b, "  %s\n", cmp.Primary.RootCause)
	}
	if cmp.Secondary != nil && cmp.Secondary.RootCause != "" {
		b.WriteString("\n" + th.Header.Render("COMPARE DIAGNOSIS") + "\n")
		fmt.Fprintf(&b, "  %s\n", cmp.Secondary.RootCause)
	}

	return b.String()
}

func renderTimings(b *strings.Builder, t diag.TimingsMs, th ui.Theme) {
	maxMs := t.Total
	if maxMs <= 0 {
		maxMs = max(t.DNS, max(t.TCP, max(t.TLS, max(t.TTFB, max(t.Transfer, t.HTTP3)))))
	}
	if maxMs <= 0 {
		maxMs = 1
	}

	rows := []struct {
		label string
		val   float64
	}{
		{"dns", t.DNS},
		{"tcp", t.TCP},
		{"tls", t.TLS},
		{"ttfb", t.TTFB},
		{"transfer", t.Transfer},
	}
	if t.HTTP3 > 0 {
		rows = append(rows, struct {
			label string
			val   float64
		}{"http3", t.HTTP3})
	}
	rows = append(rows, struct {
		label string
		val   float64
	}{"total", t.Total})

	const barWidth = 24
	for _, row := range rows {
		filled := int((row.val / maxMs) * barWidth)
		if row.val > 0 && filled == 0 {
			filled = 1
		}
		if filled > barWidth {
			filled = barWidth
		}
		bar := strings.Repeat("#", filled) + strings.Repeat(".", barWidth-filled)
		fmt.Fprintf(b, "  %-9s %7.1f ms  %s\n", row.label, row.val, th.Dim.Render("["+bar+"]"))
	}
}

func renderEnvStage(b *strings.Builder, env *diag.EnvStage, th ui.Theme) {
	mark := statusMark(env.Status, th)
	fmt.Fprintf(b, "  %s env\n", mark)
	for _, m := range env.HostsMatches {
		fmt.Fprintf(b, "      hosts override: %s -> %s (%s:%d)\n", m.Host, m.IP, env.HostsFile, m.Line)
	}
	if env.ProxyActive {
		fmt.Fprintf(b, "      proxy: %s (%s)\n", env.ProxyURL, env.ProxyEnvVar)
	} else if env.NoProxyMatched {
		fmt.Fprintf(b, "      proxy: bypassed by NO_PROXY (%s)\n", env.NoProxyRule)
	} else {
		fmt.Fprintf(b, "      proxy: none\n")
	}
	if env.SSLCertFile != "" {
		state := "present"
		if !env.SSLCertFileExists {
			state = "MISSING"
		}
		fmt.Fprintf(b, "      SSL_CERT_FILE: %s (%s)\n", env.SSLCertFile, state)
	}
	if len(env.OtherCAEnvVars) > 0 {
		keys := make([]string, 0, len(env.OtherCAEnvVars))
		for k := range env.OtherCAEnvVars {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(b, "      %s: %s\n", k, env.OtherCAEnvVars[k])
		}
	}
}

func renderDNSStage(b *strings.Builder, dns *diag.DNSStage, th ui.Theme) {
	mark := statusMark(dns.Status, th)
	fmt.Fprintf(b, "  %s dns (%.1f ms)\n", mark, dns.DurationMs)
	if dns.Skipped {
		fmt.Fprintf(b, "      skipped: %s\n", dns.SkipReason)
	}
	if dns.ViaProxy {
		fmt.Fprintf(b, "      resolved proxy host: %s\n", dns.QueryHost)
	}
	if dns.CNAME != "" {
		fmt.Fprintf(b, "      cname: %s\n", dns.CNAME)
	}
	if len(dns.IPv4) > 0 {
		fmt.Fprintf(b, "      ipv4: %s\n", strings.Join(dns.IPv4, ", "))
	}
	if len(dns.IPv6) > 0 {
		fmt.Fprintf(b, "      ipv6: %s\n", strings.Join(dns.IPv6, ", "))
	}
	if len(dns.Hints) > 0 {
		fmt.Fprintf(b, "      hints: %s\n", strings.Join(dns.Hints, ", "))
	}
	if dns.Error != "" {
		fmt.Fprintf(b, "      error: %s\n", dns.Error)
	}
}

func renderTCPStage(b *strings.Builder, tcp *diag.TCPStage, th ui.Theme) {
	mark := statusMark(tcp.Status, th)
	fmt.Fprintf(b, "  %s tcp (%.1f ms)\n", mark, tcp.DurationMs)
	if tcp.Status == diag.StatusSkip {
		fmt.Fprintf(b, "      skipped\n")
		return
	}
	if tcp.ConnectedIP != "" {
		fmt.Fprintf(b, "      connected: %s (%s)\n", tcp.ConnectedIP, tcp.ConnectedFamily)
	}
	if tcp.IPv4 != nil {
		fmt.Fprintf(b, "      ipv4 probe (%s): %s (%.1f ms)\n", tcp.IPv4.IP, probeState(tcp.IPv4), tcp.IPv4.DurationMs)
	}
	if tcp.IPv6 != nil {
		fmt.Fprintf(b, "      ipv6 probe (%s): %s (%.1f ms)\n", tcp.IPv6.IP, probeState(tcp.IPv6), tcp.IPv6.DurationMs)
	}
	if tcp.ProxyStatusCode > 0 {
		fmt.Fprintf(b, "      proxy CONNECT: HTTP %d (%s)\n", tcp.ProxyStatusCode, tcp.ProxyStatus)
	}
	if tcp.Error != "" {
		fmt.Fprintf(b, "      error: %s\n", tcp.Error)
	}
}

func renderTLSStage(b *strings.Builder, tls *diag.TLSStage, th ui.Theme) {
	mark := statusMark(tls.Status, th)
	fmt.Fprintf(b, "  %s tls (%.1f ms)\n", mark, tls.DurationMs)
	if tls.Skipped {
		fmt.Fprintf(b, "      skipped: %s\n", tls.SkipReason)
		return
	}
	if tls.StartTLSProtocol != "" {
		banner := ""
		if tls.StartTLSBanner != "" {
			banner = " | " + tls.StartTLSBanner
		}
		fmt.Fprintf(b, "      starttls: %s%s\n", tls.StartTLSProtocol, banner)
	}
	if tls.Version != "" {
		alpn := tls.ALPN
		if alpn == "" {
			alpn = "none"
		}
		fmt.Fprintf(b, "      negotiated: %s | %s | alpn=%s | sni=%s\n", tls.Version, tls.CipherSuite, alpn, tls.ServerName)
		fmt.Fprintf(b, "      verified: %v | ocsp_stapled: %v\n", tls.Verified, tls.OCSPStapled)
	}
	if tls.ClientCertRequested {
		fmt.Fprintf(b, "      mtls: client cert requested (sent=%v)\n", tls.ClientCertSent)
		if len(tls.AcceptableCAs) > 0 {
			fmt.Fprintf(b, "      acceptable client CAs: %s\n", strings.Join(tls.AcceptableCAs, "; "))
		}
	}
	for _, c := range tls.Certificates {
		name := c.CommonName
		if name == "" {
			name = c.Subject
		}
		fmt.Fprintf(b, "      cert[%d] (%s): %s | issuer=%s | expires=%s (%dd)\n",
			c.Index, c.Role, name, c.Issuer, c.NotAfter.UTC().Format("2006-01-02"), c.DaysRemaining)
		if c.Index == 0 && len(c.SANs) > 0 {
			fmt.Fprintf(b, "        sans: %s\n", formatSANPreview(c.SANs, tls.ServerName, 6))
		}
		if len(c.AIAIssuingURLs) > 0 {
			fmt.Fprintf(b, "        aia: %s\n", strings.Join(c.AIAIssuingURLs, ", "))
		}
	}
	for _, issue := range tls.PresentationIssues {
		fmt.Fprintf(b, "      chain finding [%s]: %s\n", issue.Code, issue.Detail)
	}
	if tls.CorporateMITM != nil && tls.CorporateMITM.Detected {
		fmt.Fprintf(b, "      corporate mitm: %s (issuer=%s, trusted=%v)\n", tls.CorporateMITM.Vendor, tls.CorporateMITM.Issuer, tls.CorporateMITM.Trusted)
	}
	if tls.PQFallback {
		b.WriteString("      note: post-quantum TLS ClientHello reset; succeeded with classical curves\n")
	}
	if tls.OCSP != nil {
		method := tls.OCSP.Method
		if method == "" {
			method = "ocsp"
		}
		fmt.Fprintf(b, "      %s (%s): %s", method, tls.OCSP.ResponderURL, tls.OCSP.Status)
		if tls.OCSP.RevocationReason != "" {
			fmt.Fprintf(b, " (%s)", tls.OCSP.RevocationReason)
		}
		if tls.OCSP.Error != "" {
			fmt.Fprintf(b, " (%s)", tls.OCSP.Error)
		}
		b.WriteString("\n")
	}
	if tls.Error != "" {
		fmt.Fprintf(b, "      error: %s\n", tls.Error)
	}
}

func renderHTTPStage(b *strings.Builder, h *diag.HTTPStage, th ui.Theme) {
	mark := statusMark(h.Status, th)
	fmt.Fprintf(b, "  %s http (%.1f ms)\n", mark, h.DurationMs)
	for i, hop := range h.Hops {
		flags := ""
		if hop.Downgrade {
			flags += " [HTTPS->HTTP DOWNGRADE]"
		}
		if hop.CrossOrigin {
			flags += " [cross-origin]"
		}
		fmt.Fprintf(b, "      hop[%d]: %d %s -> %s (%.1f ms)%s\n", i+1, hop.StatusCode, hop.URL, hop.Location, hop.DurationMs, flags)
	}
	if h.Skipped {
		fmt.Fprintf(b, "      skipped: %s\n", h.SkipReason)
		return
	}
	if h.ProbedInsecure {
		fmt.Fprintf(b, "      note: probed backend after TLS verification failure\n")
	}
	if h.StatusCode > 0 {
		fmt.Fprintf(b, "      response: %s (%s) | %d bytes | %s\n", h.HTTPStatus, h.Protocol, h.BodyBytes, h.FinalURL)
		if len(h.Hops) == 0 && h.StatusCode >= 300 && h.StatusCode < 400 {
			if loc := h.Headers["Location"]; loc != "" {
				fmt.Fprintf(b, "      location: %s\n", loc)
			}
		}
	}
	if h.WAFDetected {
		fmt.Fprintf(b, "      waf: %s bot/WAF block or challenge detected\n", h.WAFVendor)
	}
	if h.AltSvc != "" {
		note := ""
		if h.HTTP3Advertised {
			note = " (HTTP/3 QUIC/UDP 443 advertised; CLI/SDKs use TCP)"
		}
		fmt.Fprintf(b, "      alt-svc: %s%s\n", h.AltSvc, note)
	}
	if h.Error != "" {
		fmt.Fprintf(b, "      error: %s\n", h.Error)
	}
}

func formatSANPreview(sans []string, serverName string, limit int) string {
	if len(sans) <= limit || limit <= 0 {
		return strings.Join(sans, ", ")
	}
	shown := make([]string, 0, limit)
	lowerHost := strings.ToLower(strings.TrimSpace(serverName))
	var tailMatch string
	if lowerHost != "" {
		for i, san := range sans {
			ls := strings.ToLower(san)
			if ls == lowerHost || (strings.HasPrefix(ls, "*.") && strings.HasSuffix(lowerHost, ls[1:]) && !strings.Contains(strings.TrimSuffix(lowerHost, ls[1:]), ".")) {
				if i >= limit {
					tailMatch = san
				}
				break
			}
		}
	}
	if tailMatch != "" {
		shown = append(shown, sans[:limit-1]...)
		shown = append(shown, tailMatch)
	} else {
		shown = append(shown, sans[:limit]...)
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(shown, ", "), len(sans)-len(shown))
}

func renderHTTP3Stage(b *strings.Builder, h3 *diag.HTTP3Stage, th ui.Theme) {
	mark := statusMark(h3.Status, th)
	fmt.Fprintf(b, "  %s http3 (%.1f ms)\n", mark, h3.DurationMs)
	if h3.Skipped {
		fmt.Fprintf(b, "      skipped: %s\n", h3.SkipReason)
		return
	}
	if h3.ConnectedIP != "" {
		fmt.Fprintf(b, "      quic udp target: %s | quic handshake: %.1f ms | verified=%v\n", h3.ConnectedIP, h3.QUICMs, h3.Verified)
	}
	if h3.StatusCode > 0 {
		fmt.Fprintf(b, "      response: %s (%s) | alpn=%s | %s\n", h3.HTTPStatus, h3.Protocol, h3.ALPN, h3.TLSVersion)
	}
	if h3.Error != "" {
		fmt.Fprintf(b, "      error: %s\n", h3.Error)
	}
}

func renderCORSStage(b *strings.Builder, c *diag.CORSStage, th ui.Theme) {
	mark := statusMark(c.Status, th)
	fmt.Fprintf(b, "  %s cors preflight (%.1f ms)\n", mark, c.DurationMs)
	if c.Credentials {
		fmt.Fprintf(b, "      request: OPTIONS origin=%s method=%s credentials=true\n", c.Origin, c.RequestMethod)
	} else {
		fmt.Fprintf(b, "      request: OPTIONS origin=%s method=%s\n", c.Origin, c.RequestMethod)
	}
	if len(c.RequestHeaders) > 0 {
		fmt.Fprintf(b, "      request headers: %s\n", strings.Join(c.RequestHeaders, ", "))
	}
	if c.StatusCode > 0 {
		fmt.Fprintf(b, "      response status: %d\n", c.StatusCode)
	}
	fmt.Fprintf(b, "      allow-origin: %q | allow-methods: %q | allow-headers: %q | allow-credentials: %q\n",
		c.AllowOrigin, c.AllowMethods, c.AllowHeaders, c.AllowCredentials)
	if c.Vary != "" {
		fmt.Fprintf(b, "      vary: %s\n", c.Vary)
	}
	if !c.Passed && c.FailureReason != "" {
		fmt.Fprintf(b, "      failure [%s]: %s\n", c.FailureCode, c.FailureReason)
	}
}

func formatVerdictBadge(verdict string, exitCode int, th ui.Theme) string {
	label := fmt.Sprintf("[%s exit=%d]", strings.ToUpper(verdict), exitCode)
	switch verdict {
	case diag.VerdictOK:
		return th.Pass.Render(label)
	case diag.VerdictWarn:
		return th.Warn.Render(label)
	default:
		return th.Fail.Render(label)
	}
}

func statusMark(status string, th ui.Theme) string {
	switch status {
	case diag.StatusOK:
		return th.Pass.Render("[OK]")
	case diag.StatusWarn:
		return th.Warn.Render("[WARN]")
	case diag.StatusSkip:
		return th.Dim.Render("[SKIP]")
	default:
		return th.Fail.Render("[FAIL]")
	}
}

func probeState(p *diag.FamilyProbe) string {
	if p.Reachable {
		return "ok"
	}
	if p.ErrorKind != "" {
		return "failed: " + p.ErrorKind
	}
	return "failed"
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

// RenderBatchCLI formats a multi-target batch summary table and failure notes.
func RenderBatchCLI(batch *diag.BatchReport, noColor bool) string {
	if batch == nil {
		return ""
	}
	th := ui.NewTheme(noColor)
	var b strings.Builder

	fmt.Fprintf(&b, "%s  batch (%d total: %d ok, %d warn, %d fail | exit=%d)\n\n",
		th.Title.Render("whyhttps"), batch.Total, batch.OK, batch.Warn, batch.Fail, batch.ExitCode)
	fmt.Fprintf(&b, "  %-36s %-14s %-22s %9s  %s\n", "TARGET", "VERDICT", "CODE", "TOTAL", "CAUSE")
	fmt.Fprintf(&b, "  %s\n", th.Divider.Render(strings.Repeat("-", 104)))

	for _, r := range batch.Results {
		if r == nil {
			continue
		}
		targetLabel := r.Target.URL
		if targetLabel == "" {
			targetLabel = r.Target.Raw
		}
		badge := formatVerdictBadge(r.Verdict, r.ExitCode, th)
		fmt.Fprintf(&b, "  %-36s %-14s %-22s %7.1fms  %s\n",
			truncate(targetLabel, 36), badge, truncate(r.RootCauseCode, 22), r.TimingsMs.Total, truncate(r.RootCause, 42))
	}
	return b.String()
}

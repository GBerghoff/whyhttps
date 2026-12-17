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

	targetLabel := r.Target.URL
	if targetLabel == "" {
		targetLabel = r.Target.Raw
	}

	fmt.Fprintf(&b, "## whyhttps: `%s`\n\n", targetLabel)
	fmt.Fprintf(&b, "**Verdict:** `%s` (exit `%d`, `%s`)\n\n", strings.ToUpper(r.Verdict), r.ExitCode, r.RootCauseCode)
	fmt.Fprintf(&b, "- **Cause:** %s\n", r.RootCause)
	if r.Remediation != "" && (r.ExitCode != diag.ExitOK || r.Remediation != "None required.") {
		fmt.Fprintf(&b, "- **Fix:** %s\n", r.Remediation)
	}

	b.WriteString("\n### Stages\n\n")
	b.WriteString("| Stage | Status | Details |\n")
	b.WriteString("|---|---|---|\n")
	if env := r.Stages.Env; env != nil {
		detail := "proxy: none"
		if env.ProxyActive {
			detail = fmt.Sprintf("proxy: `%s` (%s)", env.ProxyURL, env.ProxyEnvVar)
		} else if env.NoProxyMatched {
			detail = fmt.Sprintf("bypassed by `NO_PROXY` (`%s`)", env.NoProxyRule)
		}
		if len(env.HostsMatches) > 0 {
			detail += fmt.Sprintf("; hosts override: `%s -> %s`", env.HostsMatches[0].Host, env.HostsMatches[0].IP)
		}
		fmt.Fprintf(&b, "| Env | `%s` | %s |\n", env.Status, mdCell(detail))
	}
	if d := r.Stages.DNS; d != nil {
		detail := d.SkipReason
		if d.Status == diag.StatusFail {
			detail = fmt.Sprintf("%s: %s", d.ErrorKind, d.Error)
		} else {
			ips := append(append([]string{}, d.IPv4...), d.IPv6...)
			if len(ips) > 0 {
				detail = strings.Join(ips, ", ")
			}
		}
		fmt.Fprintf(&b, "| DNS | `%s` | %s |\n", d.Status, mdCell(detail))
	}
	if tcp := r.Stages.TCP; tcp != nil {
		detail := "-"
		if tcp.Status == diag.StatusFail {
			detail = fmt.Sprintf("%s: %s", tcp.ErrorKind, tcp.Error)
		} else if tcp.ConnectedIP != "" {
			detail = fmt.Sprintf("%s (%s)", tcp.ConnectedIP, tcp.ConnectedFamily)
			if tcp.IPv6Blackhole {
				detail += "; IPv6 blackhole"
			}
		}
		fmt.Fprintf(&b, "| TCP | `%s` | %s |\n", tcp.Status, mdCell(detail))
	}
	if tls := r.Stages.TLS; tls != nil {
		detail := tls.SkipReason
		if tls.StartTLSProtocol != "" {
			prefix := "STARTTLS=" + tls.StartTLSProtocol
			if detail != "" {
				detail = prefix + "; " + detail
			} else {
				detail = prefix
			}
		}
		if !tls.Skipped {
			if tls.Version != "" {
				verStr := fmt.Sprintf("%s (%s, verified=%v)", tls.Version, orNone(tls.ALPN), tls.Verified)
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
		}
		fmt.Fprintf(&b, "| TLS | `%s` | %s |\n", tls.Status, mdCell(detail))
	}
	if h := r.Stages.HTTP; h != nil {
		detail := h.SkipReason
		if !h.Skipped {
			if h.StatusCode > 0 {
				detail = fmt.Sprintf("%s (%s)", h.HTTPStatus, h.Protocol)
				if h.ProbedInsecure {
					detail += " [probed insecure]"
				}
				if h.WAFDetected {
					detail += "; WAF=" + h.WAFVendor
				}
				if h.HTTP3Advertised {
					detail += "; Alt-Svc h3 advertised"
				}
			} else if h.ErrorKind != "" {
				detail = fmt.Sprintf("%s: %s", h.ErrorKind, h.Error)
			}
		}
		fmt.Fprintf(&b, "| HTTP | `%s` | %s |\n", h.Status, mdCell(detail))
	}
	if h3 := r.Stages.HTTP3; h3 != nil && h3.Enabled {
		detail := h3.SkipReason
		if !h3.Skipped {
			if h3.StatusCode > 0 {
				detail = fmt.Sprintf("%s (%s, alpn=%s, quic=%.1fms)", h3.HTTPStatus, h3.Protocol, h3.ALPN, h3.QUICMs)
			} else if h3.ErrorKind != "" {
				detail = fmt.Sprintf("%s: %s", h3.ErrorKind, h3.Error)
			}
		}
		fmt.Fprintf(&b, "| HTTP/3 | `%s` | %s |\n", h3.Status, mdCell(detail))
	}
	if c := r.Stages.CORS; c != nil && c.Enabled {
		detail := fmt.Sprintf("HTTP %d, ACAO=`%s`", c.StatusCode, c.AllowOrigin)
		if !c.Passed {
			detail = fmt.Sprintf("%s: %s", c.FailureCode, c.FailureReason)
		}
		fmt.Fprintf(&b, "| CORS | `%s` | %s |\n", c.Status, mdCell(detail))
	}

	if r.Stages.TLS != nil && len(r.Stages.TLS.Certificates) > 0 {
		b.WriteString("\n### Certificate Chain\n\n")
		b.WriteString("| # | Role | Subject | Issuer | Expires |\n")
		b.WriteString("|---|---|---|---|---|\n")
		for _, c := range r.Stages.TLS.Certificates {
			name := c.CommonName
			if name == "" {
				name = c.Subject
			}
			exp := fmt.Sprintf("%s (%dd)", c.NotAfter.UTC().Format("2006-01-02"), c.DaysRemaining)
			fmt.Fprintf(&b, "| %d | %s | `%s` | `%s` | %s |\n", c.Index, c.Role, mdCell(name), mdCell(c.Issuer), exp)
		}
	}

	b.WriteString("\n### Timings\n\n")
	b.WriteString("| DNS | TCP | TLS | TTFB | Transfer | Total |\n")
	b.WriteString("|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&b, "| %.1f ms | %.1f ms | %.1f ms | %.1f ms | %.1f ms | %.1f ms |\n",
		r.TimingsMs.DNS, r.TimingsMs.TCP, r.TimingsMs.TLS, r.TimingsMs.TTFB, r.TimingsMs.Transfer, r.TimingsMs.Total)

	if len(r.Warnings) > 0 {
		b.WriteString("\n### Warnings\n\n")
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "- `[%s]` %s\n", w.Stage, w.Message)
		}
	}

	return b.String()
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

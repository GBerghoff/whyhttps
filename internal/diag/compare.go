package diag

import (
	"fmt"
	"strings"
)

// Compare computes a structured difference table between primary and secondary diagnostic reports.
func Compare(primary, secondary *Report) *CompareReport {
	items := []CompareDiffItem{
		diffItem("Verdict", reportVerdict(primary), reportVerdict(secondary)),
		diffItem("Exit Code", reportExit(primary), reportExit(secondary)),
		diffItem("Root Cause", reportCause(primary), reportCause(secondary)),
		diffItem("DNS IPs", dnsIPs(primary), dnsIPs(secondary)),
		diffItem("Connected IP", connectedIP(primary), connectedIP(secondary)),
		diffItem("TLS Version / ALPN", tlsProto(primary), tlsProto(secondary)),
		diffItem("TLS Verified", tlsVerified(primary), tlsVerified(secondary)),
		diffItem("Leaf Subject", leafSubject(primary), leafSubject(secondary)),
		diffItem("Chain Issues", chainIssues(primary), chainIssues(secondary)),
		diffItem("HTTP Status", httpStatus(primary), httpStatus(secondary)),
	}
	if (primary != nil && primary.Stages.HTTP3 != nil) || (secondary != nil && secondary.Stages.HTTP3 != nil) {
		items = append(items, diffItem("HTTP/3", http3Status(primary), http3Status(secondary)))
	}
	items = append(items, diffItem("Total Timing", totalTiming(primary), totalTiming(secondary)))

	exit := ExitOK
	if primary != nil && primary.ExitCode > exit {
		exit = primary.ExitCode
	}
	if secondary != nil && secondary.ExitCode > exit {
		exit = secondary.ExitCode
	}

	return &CompareReport{
		SchemaVersion: SchemaVersion,
		ExitCode:      exit,
		Primary:       primary,
		Secondary:     secondary,
		Differences:   items,
	}
}

func diffItem(field, a, b string) CompareDiffItem {
	return CompareDiffItem{
		Field:     field,
		Primary:   a,
		Secondary: b,
		Changed:   a != b,
	}
}

func reportVerdict(r *Report) string {
	if r == nil {
		return "-"
	}
	return r.Verdict
}

func reportExit(r *Report) string {
	if r == nil {
		return "-"
	}
	return fmt.Sprintf("%d", r.ExitCode)
}

func reportCause(r *Report) string {
	if r == nil {
		return "-"
	}
	return r.RootCauseCode
}

func dnsIPs(r *Report) string {
	if r == nil || r.Stages.DNS == nil {
		return "-"
	}
	d := r.Stages.DNS
	if d.Status == StatusFail {
		return "fail: " + d.ErrorKind
	}
	ips := make([]string, 0, len(d.IPv4)+len(d.IPv6))
	ips = append(ips, d.IPv4...)
	ips = append(ips, d.IPv6...)
	if len(ips) == 0 {
		return "-"
	}
	return strings.Join(ips, ", ")
}

func connectedIP(r *Report) string {
	if r == nil || r.Stages.TCP == nil {
		return "-"
	}
	t := r.Stages.TCP
	if t.Status == StatusFail {
		return "fail: " + t.ErrorKind
	}
	if t.ConnectedIP == "" {
		return "-"
	}
	return fmt.Sprintf("%s (%s)", t.ConnectedIP, t.ConnectedFamily)
}

func tlsProto(r *Report) string {
	if r == nil || r.Stages.TLS == nil {
		return "-"
	}
	t := r.Stages.TLS
	if t.Skipped {
		return "skipped"
	}
	if t.Version == "" {
		if t.StartTLSProtocol != "" {
			return "STARTTLS " + t.StartTLSProtocol + " fail: " + t.ErrorKind
		}
		return "fail: " + t.ErrorKind
	}
	proto := t.Version
	if t.ALPN != "" {
		proto += " / " + t.ALPN
	}
	if t.StartTLSProtocol != "" {
		return "STARTTLS " + t.StartTLSProtocol + " / " + proto
	}
	return proto
}

func tlsVerified(r *Report) string {
	if r == nil || r.Stages.TLS == nil {
		return "-"
	}
	t := r.Stages.TLS
	if t.Skipped {
		return "skipped"
	}
	if t.Verified {
		return "true"
	}
	return "false (" + t.ErrorKind + ")"
}

func leafSubject(r *Report) string {
	if r == nil || r.Stages.TLS == nil || len(r.Stages.TLS.Certificates) == 0 {
		return "-"
	}
	c := r.Stages.TLS.Certificates[0]
	name := c.CommonName
	if name == "" {
		name = c.Subject
	}
	return fmt.Sprintf("%s (%dd left)", name, c.DaysRemaining)
}

func chainIssues(r *Report) string {
	if r == nil || r.Stages.TLS == nil {
		return "-"
	}
	if r.Stages.TLS.Skipped {
		return "skipped"
	}
	if len(r.Stages.TLS.PresentationIssues) == 0 {
		return "none"
	}
	codes := make([]string, 0, len(r.Stages.TLS.PresentationIssues))
	for _, issue := range r.Stages.TLS.PresentationIssues {
		codes = append(codes, issue.Code)
	}
	return strings.Join(codes, ", ")
}

func httpStatus(r *Report) string {
	if r == nil || r.Stages.HTTP == nil {
		return "-"
	}
	h := r.Stages.HTTP
	if h.Skipped {
		return "skipped"
	}
	if h.StatusCode > 0 {
		return fmt.Sprintf("%d (%s)", h.StatusCode, h.Protocol)
	}
	return "fail: " + h.ErrorKind
}

func http3Status(r *Report) string {
	if r == nil || r.Stages.HTTP3 == nil {
		return "-"
	}
	h3 := r.Stages.HTTP3
	if h3.Skipped {
		return "skipped"
	}
	if h3.StatusCode > 0 {
		return fmt.Sprintf("%d (%s)", h3.StatusCode, h3.ALPN)
	}
	if h3.ErrorKind != "" {
		return "fail: " + h3.ErrorKind
	}
	return h3.Status
}

func totalTiming(r *Report) string {
	if r == nil {
		return "-"
	}
	return fmt.Sprintf("%.1fms", r.TimingsMs.Total)
}

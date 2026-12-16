package diag

import (
	"strings"
	"testing"
	"time"
)

func TestSynthesizeCausalPrecedenceAndExitCodes(t *testing.T) {
	t.Run("healthy report returns exit 0", func(t *testing.T) {
		r := &Report{
			Target: TargetSummary{Host: "example.com", URL: "https://example.com"},
			Stages: Stages{
				DNS:  &DNSStage{Status: StatusOK, IPv4: []string{"93.184.216.34"}},
				TCP:  &TCPStage{Status: StatusOK, ConnectedIP: "93.184.216.34", ConnectedFamily: "ipv4"},
				TLS:  &TLSStage{Status: StatusOK, Version: "TLS 1.3", ALPN: "h2", Verified: true, Certificates: []CertInfo{{CommonName: "example.com", DaysRemaining: 60}}},
				HTTP: &HTTPStage{Status: StatusOK, StatusCode: 200, HTTPStatus: "200 OK", Protocol: "HTTP/2.0"},
			},
		}
		Synthesize(r)
		if r.ExitCode != ExitOK || r.Verdict != VerdictOK {
			t.Fatalf("got exit=%d verdict=%q, want 0/ok", r.ExitCode, r.Verdict)
		}
	})

	t.Run("expiring cert produces exit 1 warning", func(t *testing.T) {
		r := &Report{
			WarnDays: 30,
			Target:   TargetSummary{Host: "example.com"},
			Stages: Stages{
				TLS: &TLSStage{
					Status:   StatusOK,
					Verified: true,
					Version:  "TLS 1.3",
					Certificates: []CertInfo{{
						CommonName:    "example.com",
						DaysRemaining: 7,
						NotAfter:      time.Now().Add(7 * 24 * time.Hour),
					}},
				},
				HTTP: &HTTPStage{Status: StatusOK, StatusCode: 200},
			},
		}
		Synthesize(r)
		if r.ExitCode != ExitWarn || r.Verdict != VerdictWarn {
			t.Fatalf("got exit=%d verdict=%q, want 1/warn", r.ExitCode, r.Verdict)
		}
		if r.RootCauseCode != "cert_expiring_soon" {
			t.Fatalf("RootCauseCode = %q, want cert_expiring_soon", r.RootCauseCode)
		}
	})

	t.Run("missing intermediate takes precedence over insecure http 200", func(t *testing.T) {
		r := &Report{
			Target: TargetSummary{Host: "badchain.internal"},
			Stages: Stages{
				DNS: &DNSStage{Status: StatusOK},
				TCP: &TCPStage{Status: StatusOK},
				TLS: &TLSStage{
					Status:    StatusFail,
					ErrorKind: "missing_intermediate",
					Certificates: []CertInfo{{
						CommonName:     "badchain.internal",
						Issuer:         "CN=Demo Intermediate CA",
						AIAIssuingURLs: []string{"http://pki.internal/intermediate.crt"},
					}},
					PresentationIssues: []PresentationIssue{{
						Code:    "missing_intermediate",
						AIAURLs: []string{"http://pki.internal/intermediate.crt"},
					}},
				},
				HTTP: &HTTPStage{Status: StatusOK, ProbedInsecure: true, StatusCode: 200},
			},
		}
		Synthesize(r)
		if r.ExitCode != ExitTLS {
			t.Fatalf("ExitCode = %d, want %d", r.ExitCode, ExitTLS)
		}
		if !strings.Contains(r.RootCause, "AIA") || !strings.Contains(r.Remediation, "full certificate chain") {
			t.Fatalf("unexpected diagnosis: cause=%q fix=%q", r.RootCause, r.Remediation)
		}
	})

	t.Run("dns failure returns exit 3", func(t *testing.T) {
		r := &Report{
			Target: TargetSummary{Host: "nope.invalid"},
			Stages: Stages{DNS: &DNSStage{Status: StatusFail, QueryHost: "nope.invalid", ErrorKind: "dns_nxdomain"}},
		}
		Synthesize(r)
		if r.ExitCode != ExitDNS {
			t.Fatalf("ExitCode = %d, want %d", r.ExitCode, ExitDNS)
		}
	})

	t.Run("tcp failure returns exit 4", func(t *testing.T) {
		r := &Report{
			Target: TargetSummary{Host: "127.0.0.1", Port: "8443"},
			Stages: Stages{
				DNS: &DNSStage{Status: StatusOK},
				TCP: &TCPStage{Status: StatusFail, ErrorKind: "tcp_refused"},
			},
		}
		Synthesize(r)
		if r.ExitCode != ExitConnect {
			t.Fatalf("ExitCode = %d, want %d", r.ExitCode, ExitConnect)
		}
	})

	t.Run("http failure returns exit 6", func(t *testing.T) {
		r := &Report{
			Target: TargetSummary{Host: "example.com"},
			Stages: Stages{
				DNS:  &DNSStage{Status: StatusOK},
				TCP:  &TCPStage{Status: StatusOK},
				TLS:  &TLSStage{Status: StatusOK, Verified: true},
				HTTP: &HTTPStage{Status: StatusFail, ErrorKind: "redirect_loop", Hops: make([]RedirectHop, 3)},
			},
		}
		Synthesize(r)
		if r.ExitCode != ExitHTTP {
			t.Fatalf("ExitCode = %d, want %d", r.ExitCode, ExitHTTP)
		}
	})

	t.Run("cors failure returns exit 7", func(t *testing.T) {
		r := &Report{
			Target: TargetSummary{Host: "api.example.com"},
			Stages: Stages{
				DNS:  &DNSStage{Status: StatusOK},
				TCP:  &TCPStage{Status: StatusOK},
				TLS:  &TLSStage{Status: StatusOK, Verified: true},
				HTTP: &HTTPStage{Status: StatusOK, StatusCode: 200},
				CORS: &CORSStage{
					Enabled:       true,
					Status:        StatusFail,
					Origin:        "https://app.example.com",
					FailureCode:   "cors_wildcard_with_credentials",
					FailureReason: "ACAO is * with credentials",
				},
			},
		}
		Synthesize(r)
		if r.ExitCode != ExitCORS {
			t.Fatalf("ExitCode = %d, want %d", r.ExitCode, ExitCORS)
		}
	})
}

func TestCompare(t *testing.T) {
	a := &Report{
		Verdict:   VerdictOK,
		ExitCode:  ExitOK,
		TimingsMs: TimingsMs{Total: 12.4},
		Stages:    Stages{HTTP: &HTTPStage{StatusCode: 200, Protocol: "HTTP/2.0"}},
	}
	b := &Report{
		Verdict:       VerdictFail,
		ExitCode:      ExitTLS,
		RootCauseCode: "missing_intermediate",
		TimingsMs:     TimingsMs{Total: 18.9},
		Stages:        Stages{TLS: &TLSStage{ErrorKind: "missing_intermediate"}},
	}
	cmp := Compare(a, b)
	if cmp.ExitCode != ExitTLS {
		t.Fatalf("Compare ExitCode = %d, want %d", cmp.ExitCode, ExitTLS)
	}
	if len(cmp.Differences) == 0 {
		t.Fatal("expected diff rows")
	}
}

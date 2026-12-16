package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

func sampleReport() *diag.Report {
	r := &diag.Report{
		SchemaVersion: diag.SchemaVersion,
		Target: diag.TargetSummary{
			Raw:    "https://api.example.com",
			URL:    "https://api.example.com",
			Scheme: "https",
			Host:   "api.example.com",
			Port:   "443",
			SNI:    "api.example.com",
		},
		TimingsMs: diag.TimingsMs{DNS: 4.1, TCP: 8.2, TLS: 14.5, TTFB: 20.0, Transfer: 1.2, Total: 48.0},
		Stages: diag.Stages{
			Env: &diag.EnvStage{
				Status:      diag.StatusOK,
				ProxyActive: true,
				ProxyURL:    "http://[REDACTED]@proxy.internal:8080",
			},
			DNS: &diag.DNSStage{Status: diag.StatusOK, IPv4: []string{"127.0.0.1"}},
			TCP: &diag.TCPStage{Status: diag.StatusOK, ConnectedIP: "127.0.0.1", ConnectedFamily: "ipv4"},
			TLS: &diag.TLSStage{
				Status:    diag.StatusFail,
				ErrorKind: "missing_intermediate",
				Certificates: []diag.CertInfo{{
					Index:          0,
					Role:           "leaf",
					CommonName:     "api.example.com",
					Issuer:         "CN=Example Intermediate",
					AIAIssuingURLs: []string{"http://pki.example.com/int.crt"},
				}},
			},
			HTTP: &diag.HTTPStage{Status: diag.StatusOK, ProbedInsecure: true, StatusCode: 200, HTTPStatus: "200 OK", Protocol: "HTTP/1.1"},
		},
	}
	diag.Synthesize(r)
	return r
}

func TestRenderJSONContract(t *testing.T) {
	r := sampleReport()
	raw, err := RenderJSON(r)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	required := []string{"target", "verdict", "exit_code", "root_cause", "remediation", "stages", "timings_ms", "warnings"}
	for _, k := range required {
		if _, ok := decoded[k]; !ok {
			t.Errorf("JSON missing required field %q", k)
		}
	}
}

func TestRenderCLIAndShortNoColor(t *testing.T) {
	r := sampleReport()

	cliOut := RenderCLI(r, true)
	if strings.Contains(cliOut, "\x1b[") {
		t.Fatalf("RenderCLI with noColor=true emitted ANSI escapes: %q", cliOut)
	}
	if !strings.Contains(cliOut, "DIAGNOSIS") || !strings.Contains(cliOut, "TIMINGS") || !strings.Contains(cliOut, "STAGES") {
		t.Fatalf("RenderCLI missing expected sections:\n%s", cliOut)
	}

	shortOut := RenderShort(r, true)
	if strings.Contains(shortOut, "\x1b[") {
		t.Fatalf("RenderShort with noColor=true emitted ANSI escapes")
	}
	lines := strings.Split(strings.TrimSpace(shortOut), "\n")
	if len(lines) > 6 {
		t.Fatalf("RenderShort too long (%d lines):\n%s", len(lines), shortOut)
	}
}

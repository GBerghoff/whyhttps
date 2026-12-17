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

func TestRenderMarkdownAndBatchFormats(t *testing.T) {
	r := sampleReport()
	md := RenderMarkdown(r)
	for _, want := range []string{"## whyhttps:", "**Verdict:**", "| Stage | Status | Details |", "### Certificate Chain", "### Timings"} {
		if !strings.Contains(md, want) {
			t.Fatalf("RenderMarkdown missing %q:\n%s", want, md)
		}
	}

	okRep := &diag.Report{
		SchemaVersion: diag.SchemaVersion,
		Target:        diag.TargetSummary{Raw: "https://ok.internal", URL: "https://ok.internal"},
		TimingsMs:     diag.TimingsMs{Total: 10.2},
	}
	diag.Synthesize(okRep)

	cmp := diag.Compare(okRep, r)
	cmpMD := RenderCompareMarkdown(cmp)
	if !strings.Contains(cmpMD, "## whyhttps compare") || !strings.Contains(cmpMD, "| Field | Primary | Compare | Changed |") {
		t.Fatalf("RenderCompareMarkdown unexpected:\n%s", cmpMD)
	}

	batch := diag.NewBatchReport([]*diag.Report{okRep, r})
	batchMD := RenderBatchMarkdown(batch)
	if !strings.Contains(batchMD, "## whyhttps batch") || !strings.Contains(batchMD, "missing_intermediate") {
		t.Fatalf("RenderBatchMarkdown unexpected:\n%s", batchMD)
	}
	batchCLI := RenderBatchCLI(batch, true)
	if strings.Contains(batchCLI, "\x1b[") || !strings.Contains(batchCLI, "2 total") {
		t.Fatalf("RenderBatchCLI unexpected:\n%s", batchCLI)
	}
	batchShort := RenderBatchShort(batch, true)
	if len(strings.Split(strings.TrimSpace(batchShort), "\n")) != 2 {
		t.Fatalf("RenderBatchShort unexpected:\n%s", batchShort)
	}

	jsonBytes, err := RenderBatchJSON(batch)
	if err != nil {
		t.Fatalf("RenderBatchJSON: %v", err)
	}
	var arr []map[string]any
	if err := json.Unmarshal(jsonBytes, &arr); err != nil || len(arr) != 2 {
		t.Fatalf("expected 2-element JSON array, got err=%v raw=%s", err, jsonBytes)
	}
}

func TestFormatSANPreviewTruncatesAndPromotesTargetMatch(t *testing.T) {
	sans := []string{
		"a1.example.com", "a2.example.com", "a3.example.com", "a4.example.com",
		"a5.example.com", "a6.example.com", "a7.example.com", "a8.example.com",
		"target.example.com", "z9.example.com",
	}
	got := formatSANPreview(sans, "target.example.com", 6)
	if !strings.Contains(got, "target.example.com") || !strings.Contains(got, "(+4 more)") {
		t.Fatalf("formatSANPreview(%q) did not promote matching SAN or show (+4 more)", got)
	}
	if strings.Contains(got, "a6.example.com") || strings.Contains(got, "z9.example.com") {
		t.Fatalf("formatSANPreview(%q) did not cap list to 6 entries", got)
	}
}

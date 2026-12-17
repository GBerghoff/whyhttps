package demo

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"testing"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/probe"
)

func TestDemoLabAllScenariosAndCleanup(t *testing.T) {
	lab, err := NewLab()
	if err != nil {
		t.Fatalf("NewLab: %v", err)
	}
	defer func() { _ = lab.Close() }()

	showcase, err := lab.RunAll(context.Background())
	if err != nil {
		t.Fatalf("RunAll: %v", err)
	}
	if len(showcase.Results) != 9 {
		t.Fatalf("expected 9 scenario results, got %d", len(showcase.Results))
	}
	if showcase.Compare == nil || showcase.Compare.ExitCode != diag.ExitTLS {
		t.Fatalf("unexpected Compare result: %+v", showcase.Compare)
	}

	want := map[string]struct {
		exit int
		code string
	}{
		"healthy":              {diag.ExitOK, "healthy"},
		"missing-intermediate": {diag.ExitTLS, "missing_intermediate"},
		"expired":              {diag.ExitTLS, "cert_expired"},
		"wrong-san":            {diag.ExitTLS, "hostname_mismatch"},
		"mtls":                 {diag.ExitTLS, "mtls_required"},
		"redirect-loop":        {diag.ExitHTTP, "redirect_loop"},
		"bad-cors":             {diag.ExitCORS, "cors_wildcard_with_credentials"},
		"ocsp-revoked":         {diag.ExitTLS, "cert_revoked"},
		"corp-mitm":            {diag.ExitTLS, "corporate_mitm_untrusted"},
	}

	for _, res := range showcase.Results {
		w, ok := want[res.Scenario.Name]
		if !ok {
			t.Fatalf("unexpected scenario %q", res.Scenario.Name)
		}
		if res.Report.ExitCode != w.exit || res.Report.RootCauseCode != w.code {
			t.Errorf("scenario %s: got exit=%d code=%q (%s), want %d/%q",
				res.Scenario.Name, res.Report.ExitCode, res.Report.RootCauseCode, res.Report.RootCause, w.exit, w.code)
		}
	}

	// Verify AIA URL serves the real intermediate DER certificate.
	resp, err := http.Get(lab.AIAURL)
	if err != nil {
		t.Fatalf("GET AIAURL: %v", err)
	}
	rawDER, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	parsedInt, err := x509.ParseCertificate(rawDER)
	if err != nil || !parsedInt.Equal(lab.IntermediateCert) {
		t.Fatalf("AIA intermediate mismatch: err=%v", err)
	}

	// Verify WriteTempCerts works and allows mTLS scenario to pass with ExitOK.
	certDir, caPath, clientCertPath, clientKeyPath, err := lab.WriteTempCerts()
	if err != nil {
		t.Fatalf("WriteTempCerts: %v", err)
	}
	mtlsSc, _ := lab.FindScenario("mtls")
	opts := mtlsSc.Options
	opts.RootCAs = nil
	opts.CACertFile = caPath
	opts.ClientCertFile = clientCertPath
	opts.ClientKeyFile = clientKeyPath

	rep := probe.Run(context.Background(), mtlsSc.URL, opts)
	if rep.ExitCode != diag.ExitOK {
		t.Fatalf("mtls with temp certs failed: exit=%d (%s: %s)", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
	}

	_ = lab.Close()
	if _, err := os.Stat(certDir); !os.IsNotExist(err) {
		t.Fatalf("expected Close() to remove temp cert dir %s", certDir)
	}
}

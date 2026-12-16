package probe

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

func TestRunBatchOrderAndHighestExitCode(t *testing.T) {
	pki := newTestPKI(t)
	leafOK, keyOK, _, _ := pki.issueLeaf(t, leafSpec{
		cn:  "127.0.0.1",
		ips: []net.IP{net.ParseIP("127.0.0.1")},
	})
	okPort, stopOK := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.tlsCert(t, leafOK, keyOK, pki.IntermediateCert)},
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer stopOK()

	leafBad, keyBad, _, _ := pki.issueLeaf(t, leafSpec{
		cn:      "127.0.0.1",
		ips:     []net.IP{net.ParseIP("127.0.0.1")},
		aiaURLs: []string{"http://pki.example.internal/int.crt"},
	})
	badPort, stopBad := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.tlsCert(t, leafBad, keyBad)},
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer stopBad()

	targets := []string{
		"https://127.0.0.1:" + okPort,
		"https://127.0.0.1:" + badPort,
	}

	batch := RunBatch(context.Background(), targets, baseTestOpts(t, pki), 2)
	if batch.Total != 2 || batch.OK != 1 || batch.Fail != 1 {
		t.Fatalf("unexpected counts: %+v", batch)
	}
	if batch.ExitCode != diag.ExitTLS {
		t.Fatalf("ExitCode = %d, want %d", batch.ExitCode, diag.ExitTLS)
	}
	if batch.Results[0].ExitCode != diag.ExitOK || batch.Results[1].ExitCode != diag.ExitTLS {
		t.Fatalf("order mismatch: %d, %d", batch.Results[0].ExitCode, batch.Results[1].ExitCode)
	}
}

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

func buildBinary(t *testing.T) string {
	t.Helper()
	name := "whyhttps"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}
	return bin
}

func runCLI(t *testing.T, bin string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	// Clear proxy env vars so host settings never interfere with offline tests.
	var env []string
	for _, e := range os.Environ() {
		upper := strings.ToUpper(e)
		if strings.HasPrefix(upper, "HTTP_PROXY=") ||
			strings.HasPrefix(upper, "HTTPS_PROXY=") ||
			strings.HasPrefix(upper, "ALL_PROXY=") ||
			strings.HasPrefix(upper, "SSL_CERT_FILE=") {
			continue
		}
		env = append(env, e)
	}
	cmd.Env = env

	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return 0, stdout.String(), stderr.String()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	}
	t.Fatalf("unexpected run error: %v", err)
	return -1, "", ""
}

func startCLITestPKIServer(t *testing.T, omitIntermediate bool, expireInDays int) (port string, rootPEMPath string, stop func()) {
	t.Helper()
	now := time.Now().UTC()

	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CLI Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)

	intKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "CLI Intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(180 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	intDER, _ := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, &intKey.PublicKey, rootKey)
	intCert, _ := x509.ParseCertificate(intDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Duration(expireInDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IssuingCertificateURL: []string{"http://pki.local/int.crt"},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, &leafKey.PublicKey, intKey)
	leafCert, _ := x509.ParseCertificate(leafDER)

	chain := [][]byte{leafCert.Raw}
	if !omitIntermediate {
		chain = append(chain, intCert.Raw)
	}
	tlsCert := tls.Certificate{Certificate: chain, PrivateKey: leafKey}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})}
	go func() { _ = srv.Serve(tlsLn) }()

	rootPath := filepath.Join(t.TempDir(), "root.pem")
	_ = os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), 0o600)
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p, rootPath, func() { _ = srv.Close() }
}

func TestCLIExitCodesAndOutputModes(t *testing.T) {
	bin := buildBinary(t)

	// Exit 0: healthy HTTPS
	okPort, okRoot, stopOK := startCLITestPKIServer(t, false, 90)
	defer stopOK()
	code, out, _ := runCLI(t, bin, "https://127.0.0.1:"+okPort, "--cacert", okRoot, "--json", "--no-proxy")
	if code != diag.ExitOK {
		t.Fatalf("healthy exit=%d, want 0\nout=%s", code, out)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out)
	}

	// Exit 1: expiring cert warning with --short and --no-color
	warnPort, warnRoot, stopWarn := startCLITestPKIServer(t, false, 5)
	defer stopWarn()
	code, shortOut, _ := runCLI(t, bin, "https://127.0.0.1:"+warnPort, "--cacert", warnRoot, "--short", "--no-color", "--no-proxy")
	if code != diag.ExitWarn {
		t.Fatalf("warn exit=%d, want 1\nout=%s", code, shortOut)
	}
	if strings.Contains(shortOut, "\x1b[") || !strings.Contains(shortOut, "cert_expiring_soon") {
		t.Fatalf("unexpected short output:\n%s", shortOut)
	}

	// Exit 2: conflicting flags & invalid target & non-TTY tui
	code, _, _ = runCLI(t, bin, "https://127.0.0.1:"+okPort, "--json", "--short")
	if code != diag.ExitUsage {
		t.Fatalf("conflict flags exit=%d, want 2", code)
	}
	code, _, _ = runCLI(t, bin, "ftp://example.com")
	if code != diag.ExitUsage {
		t.Fatalf("bad scheme exit=%d, want 2", code)
	}
	code, _, _ = runCLI(t, bin, "tui", "https://127.0.0.1:"+okPort)
	if code != diag.ExitUsage {
		t.Fatalf("non-tty tui exit=%d, want 2", code)
	}

	// Exit 3: DNS failure (deterministic invalid --resolve)
	code, _, _ = runCLI(t, bin, "https://example.invalid", "--resolve", "not-an-ip", "--no-proxy")
	if code != diag.ExitDNS {
		t.Fatalf("dns exit=%d, want 3", code)
	}

	// Exit 4: TCP refused
	closedLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	_, closedPort, _ := net.SplitHostPort(closedLn.Addr().String())
	_ = closedLn.Close()
	code, _, _ = runCLI(t, bin, "https://127.0.0.1:"+closedPort, "--no-proxy")
	if code != diag.ExitConnect {
		t.Fatalf("tcp refused exit=%d, want 4", code)
	}

	// Exit 5: missing intermediate
	badChainPort, badChainRoot, stopBad := startCLITestPKIServer(t, true, 90)
	defer stopBad()
	code, tlsOut, _ := runCLI(t, bin, "https://127.0.0.1:"+badChainPort, "--cacert", badChainRoot, "--json", "--no-proxy")
	if code != diag.ExitTLS || !strings.Contains(tlsOut, "missing_intermediate") {
		t.Fatalf("missing intermediate exit=%d, want 5\nout=%s", code, tlsOut)
	}

	// Compare mode: healthy vs missing intermediate -> exit 5
	code, cmpOut, _ := runCLI(t, bin, "https://127.0.0.1:"+okPort, "--compare", "https://127.0.0.1:"+badChainPort, "--cacert", okRoot, "--no-color", "--no-proxy")
	if code != diag.ExitTLS || !strings.Contains(cmpOut, "whyhttps compare") {
		t.Fatalf("compare exit=%d, want 5\nout=%s", code, cmpOut)
	}

	// Exit 6 & Exit 7: HTTP 500 & CORS fail
	httpLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/cors" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	})}
	go func() { _ = srv.Serve(httpLn) }()
	defer func() { _ = srv.Close() }()
	_, hp, _ := net.SplitHostPort(httpLn.Addr().String())

	code, _, _ = runCLI(t, bin, "http://127.0.0.1:"+hp, "--no-proxy")
	if code != diag.ExitHTTP {
		t.Fatalf("http 500 exit=%d, want 6", code)
	}
	code, _, _ = runCLI(t, bin, "http://127.0.0.1:"+hp+"/cors", "--origin", "https://app.example", "--no-proxy")
	if code != diag.ExitCORS {
		t.Fatalf("cors fail exit=%d, want 7", code)
	}
}

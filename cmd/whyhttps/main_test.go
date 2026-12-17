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

func runCLI(t *testing.T, bin string, args ...string) (int, string) {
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
		return 0, stdout.String()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stdout.String()
	}
	t.Fatalf("unexpected run error: %v (stderr: %s)", err, stderr.String())
	return -1, ""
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
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}),
	}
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
	code, out := runCLI(t, bin, "https://127.0.0.1:"+okPort, "--cacert", okRoot, "--json", "--no-proxy")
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
	code, shortOut := runCLI(t, bin, "https://127.0.0.1:"+warnPort, "--cacert", warnRoot, "--short", "--no-color", "--no-proxy")
	if code != diag.ExitWarn {
		t.Fatalf("warn exit=%d, want 1\nout=%s", code, shortOut)
	}
	if strings.Contains(shortOut, "\x1b[") || !strings.Contains(shortOut, "cert_expiring_soon") {
		t.Fatalf("unexpected short output:\n%s", shortOut)
	}

	// Exit 2: conflicting flags & invalid target & non-TTY tui
	code, _ = runCLI(t, bin, "https://127.0.0.1:"+okPort, "--json", "--short")
	if code != diag.ExitUsage {
		t.Fatalf("conflict flags exit=%d, want 2", code)
	}
	code, _ = runCLI(t, bin, "ftp://example.com")
	if code != diag.ExitUsage {
		t.Fatalf("bad scheme exit=%d, want 2", code)
	}
	code, _ = runCLI(t, bin, "https://127.0.0.1:"+okPort, "--tui")
	if code != diag.ExitUsage {
		t.Fatalf("non-tty --tui exit=%d, want 2", code)
	}

	// Exit 3: DNS failure (invalid --resolve IP)
	code, _ = runCLI(t, bin, "https://example.invalid", "--resolve", "not-an-ip", "--no-proxy")
	if code != diag.ExitDNS {
		t.Fatalf("dns exit=%d, want 3", code)
	}

	// Exit 4: TCP refused
	closedLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	_, closedPort, _ := net.SplitHostPort(closedLn.Addr().String())
	_ = closedLn.Close()
	code, _ = runCLI(t, bin, "https://127.0.0.1:"+closedPort, "--no-proxy")
	if code != diag.ExitConnect {
		t.Fatalf("tcp refused exit=%d, want 4", code)
	}

	// Exit 5: missing intermediate
	badChainPort, badChainRoot, stopBad := startCLITestPKIServer(t, true, 90)
	defer stopBad()
	code, tlsOut := runCLI(t, bin, "https://127.0.0.1:"+badChainPort, "--cacert", badChainRoot, "--json", "--no-proxy")
	if code != diag.ExitTLS || !strings.Contains(tlsOut, "missing_intermediate") {
		t.Fatalf("missing intermediate exit=%d, want 5\nout=%s", code, tlsOut)
	}

	// Compare mode: healthy vs missing intermediate -> exit 5
	code, cmpOut := runCLI(t, bin, "https://127.0.0.1:"+okPort, "--compare", "https://127.0.0.1:"+badChainPort, "--cacert", okRoot, "--no-color", "--no-proxy")
	if code != diag.ExitTLS || !strings.Contains(cmpOut, "whyhttps compare") {
		t.Fatalf("compare exit=%d, want 5\nout=%s", code, cmpOut)
	}

	// Exit 6 & Exit 7: HTTP 500 & CORS fail
	httpLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if r.URL.Path == "/cors" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		}),
	}
	go func() { _ = srv.Serve(httpLn) }()
	defer func() { _ = srv.Close() }()
	_, hp, _ := net.SplitHostPort(httpLn.Addr().String())

	code, _ = runCLI(t, bin, "http://127.0.0.1:"+hp, "--no-proxy")
	if code != diag.ExitHTTP {
		t.Fatalf("http 500 exit=%d, want 6", code)
	}
	code, _ = runCLI(t, bin, "http://127.0.0.1:"+hp+"/cors", "--origin", "https://app.example", "--no-proxy")
	if code != diag.ExitCORS {
		t.Fatalf("cors fail exit=%d, want 7", code)
	}

	// Markdown single and compare modes.
	code, mdOut := runCLI(t, bin, "https://127.0.0.1:"+badChainPort, "--cacert", badChainRoot, "--md", "--no-proxy")
	if code != diag.ExitTLS || !strings.Contains(mdOut, "## whyhttps:") || !strings.Contains(mdOut, "missing_intermediate") {
		t.Fatalf("md mode unexpected: code=%d out=%s", code, mdOut)
	}
	code, cmpMD := runCLI(t, bin, "https://127.0.0.1:"+okPort, "--compare", "https://127.0.0.1:"+badChainPort, "--cacert", okRoot, "--md", "--no-proxy")
	if code != diag.ExitTLS || !strings.Contains(cmpMD, "## whyhttps compare") {
		t.Fatalf("compare md unexpected: code=%d out=%s", code, cmpMD)
	}

	// Batch mode: positional args, --input file, and stdin ('-').
	code, batchJSON := runCLI(t, bin, "https://127.0.0.1:"+okPort, "https://127.0.0.1:"+badChainPort, "--cacert", okRoot, "--json", "--no-proxy", "--concurrency", "2")
	if code != diag.ExitTLS {
		t.Fatalf("batch positional exit=%d, want 5\nout=%s", code, batchJSON)
	}
	var batchArr []map[string]any
	if err := json.Unmarshal([]byte(batchJSON), &batchArr); err != nil || len(batchArr) != 2 {
		t.Fatalf("batch --json did not return 2-element array: err=%v out=%s", err, batchJSON)
	}

	targetsFile := filepath.Join(t.TempDir(), "targets.txt")
	_ = os.WriteFile(targetsFile, []byte("# comment\nhttps://127.0.0.1:"+okPort+"\nhttp://127.0.0.1:"+hp+"\n"), 0o600)
	code, batchMD := runCLI(t, bin, "--input", targetsFile, "--cacert", okRoot, "--md", "--no-proxy")
	if code != diag.ExitHTTP || !strings.Contains(batchMD, "## whyhttps batch") {
		t.Fatalf("batch --input --md exit=%d, want 6\nout=%s", code, batchMD)
	}

	stdinCmd := exec.Command(bin, "--input", "-", "--cacert", okRoot, "--short", "--no-color", "--no-proxy")
	stdinCmd.Stdin = strings.NewReader("https://127.0.0.1:" + okPort + "\n")
	stdinOut, stdinErr := stdinCmd.CombinedOutput()
	if stdinErr != nil || !strings.Contains(string(stdinOut), "healthy") {
		t.Fatalf("stdin batch failed: err=%v out=%s", stdinErr, stdinOut)
	}

	// Proxy flag conflict validation.
	code, _ = runCLI(t, bin, "https://127.0.0.1:"+okPort, "--proxy", "socks5://127.0.0.1:1080", "--no-proxy")
	if code != diag.ExitUsage {
		t.Fatalf("--proxy + --no-proxy exit=%d, want 2", code)
	}

	// -o snapshot saving + file-aware --compare.
	snap1 := filepath.Join(t.TempDir(), "healthy.json")
	snap2 := filepath.Join(t.TempDir(), "badchain.json")
	code, _ = runCLI(t, bin, "https://127.0.0.1:"+okPort, "--cacert", okRoot, "--no-proxy", "-o", snap1, "--short", "--no-color")
	if code != diag.ExitOK {
		t.Fatalf("-o healthy snapshot exit=%d, want 0", code)
	}
	code, _ = runCLI(t, bin, "https://127.0.0.1:"+badChainPort, "--cacert", badChainRoot, "--no-proxy", "-o", snap2, "--short", "--no-color")
	if code != diag.ExitTLS {
		t.Fatalf("-o badchain snapshot exit=%d, want 5", code)
	}

	// Compare two saved snapshots without any network access.
	code, snapCmpOut := runCLI(t, bin, snap1, "--compare", snap2, "--md")
	if code != diag.ExitTLS || !strings.Contains(snapCmpOut, "## whyhttps compare") || !strings.Contains(snapCmpOut, "missing_intermediate") {
		t.Fatalf("snapshot compare unexpected: exit=%d out=%s", code, snapCmpOut)
	}

	// Compare live endpoint against saved snapshot.
	code, mixedCmpOut := runCLI(t, bin, "https://127.0.0.1:"+okPort, "--compare", snap2, "--cacert", okRoot, "--no-proxy", "--no-color")
	if code != diag.ExitTLS || !strings.Contains(mixedCmpOut, "whyhttps compare") {
		t.Fatalf("live vs snapshot compare unexpected: exit=%d out=%s", code, mixedCmpOut)
	}
}

func runInProcess(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	origOut, origErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stdout: %v", err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stderr: %v", err)
	}
	os.Stdout = wOut
	os.Stderr = wErr
	defer func() {
		os.Stdout = origOut
		os.Stderr = origErr
	}()

	outCh := make(chan string, 1)
	errCh := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(rOut)
		outCh <- string(b)
	}()
	go func() {
		b, _ := io.ReadAll(rErr)
		errCh <- string(b)
	}()

	code := execute(args)
	_ = wOut.Close()
	_ = wErr.Close()
	stdout := <-outCh
	stderr := <-errCh
	_ = rOut.Close()
	_ = rErr.Close()
	return code, stdout, stderr
}

func TestExecuteInProcessUXAndCoverage(t *testing.T) {
	// Zero-arg invocation prints compact quickstart to stderr and returns ExitUsage.
	code, stdout, stderr := runInProcess(t)
	if code != diag.ExitUsage || stdout != "" {
		t.Fatalf("zero-arg: code=%d stdout=%q, want 2 and empty stdout", code, stdout)
	}
	if !strings.Contains(stderr, "Quickstart:") || strings.Contains(stderr, "--cors-headers") {
		t.Fatalf("zero-arg stderr should show compact quickstart without full flag dump:\n%s", stderr)
	}

	// Zero-arg with --json emits structured JSON usage error on stdout without quickstart spam.
	code, stdout, _ = runInProcess(t, "--json")
	if code != diag.ExitUsage || !strings.Contains(stdout, `"invalid_usage"`) {
		t.Fatalf("zero-arg --json: code=%d stdout=%q", code, stdout)
	}

	// Root --help groups flags into 4 sections with zero subcommands.
	code, helpOut, _ := runInProcess(t, "--help")
	if code != diag.ExitOK {
		t.Fatalf("--help exit=%d, want 0", code)
	}
	for _, section := range []string{
		"Output Flags:",
		"TLS & Protocol Flags:",
		"Network, HTTP & CORS Flags:",
		"Compare, Batch & General Flags:",
	} {
		if !strings.Contains(helpOut, section) {
			t.Fatalf("--help missing section %q:\n%s", section, helpOut)
		}
	}
	if strings.Contains(helpOut, "Available Commands:") || strings.Contains(helpOut, "--cors-credentials") || strings.Contains(helpOut, "--starttls") {
		t.Fatalf("--help should not expose subcommands or removed flags:\n%s", helpOut)
	}

	// Version flag (-v / --version).
	code, verOut, _ := runInProcess(t, "--version")
	if code != diag.ExitOK || !strings.Contains(verOut, "whyhttps ") {
		t.Fatalf("--version failed: code=%d out=%s", code, verOut)
	}
	code, verShortOut, _ := runInProcess(t, "-v")
	if code != diag.ExitOK || !strings.Contains(verShortOut, "whyhttps ") {
		t.Fatalf("-v failed: code=%d out=%s", code, verShortOut)
	}

	// In-process diagnostic, compare, and batch execution.
	okPort, okRoot, stopOK := startCLITestPKIServer(t, false, 90)
	defer stopOK()
	badPort, _, stopBad := startCLITestPKIServer(t, true, 90)
	defer stopBad()

	snapFile := filepath.Join(t.TempDir(), "ok.json")
	code, _, _ = runInProcess(t, "https://127.0.0.1:"+okPort, "--cacert", okRoot, "--no-proxy", "--short", "--no-color", "-o", snapFile)
	if code != diag.ExitOK {
		t.Fatalf("in-process single probe exit=%d, want 0", code)
	}

	code, cmpOut, _ := runInProcess(t, snapFile, "--compare", "https://127.0.0.1:"+badPort, "--cacert", okRoot, "--no-proxy", "--no-color")
	if code != diag.ExitTLS || !strings.Contains(cmpOut, "whyhttps compare") {
		t.Fatalf("in-process compare exit=%d, out=%s", code, cmpOut)
	}

	code, batchOut, _ := runInProcess(t, "https://127.0.0.1:"+okPort, "https://127.0.0.1:"+okPort, "--cacert", okRoot, "--no-proxy", "--no-color")
	if code != diag.ExitOK || !strings.Contains(batchOut, "batch (2 total:") {
		t.Fatalf("in-process batch exit=%d, out=%s", code, batchOut)
	}
}

func TestColdAuditRegressions(t *testing.T) {
	shortCertPort, shortCertRoot, stopShortCert := startCLITestPKIServer(t, false, 5)
	defer stopShortCert()

	// 1. target.raw redaction in valid & invalid targets.
	code, jsonOut, _ := runInProcess(t, "https://alice:topsecret@127.0.0.1:"+shortCertPort+"/v1?token=tok999", "--cacert", shortCertRoot, "--no-proxy", "--json")
	if code != diag.ExitWarn {
		t.Fatalf("expected warn exit=1, got %d\n%s", code, jsonOut)
	}
	for _, secret := range []string{"alice", "topsecret", "tok999"} {
		if strings.Contains(jsonOut, secret) {
			t.Fatalf("secret %q leaked in JSON output:\n%s", secret, jsonOut)
		}
	}

	code, badJSON, badErr := runInProcess(t, "https://alice:topsecret@127.0.0.1:99999?token=tok999", "--json")
	if code != diag.ExitUsage {
		t.Fatalf("expected usage exit=2, got %d", code)
	}
	for _, secret := range []string{"alice", "topsecret", "tok999"} {
		if strings.Contains(badJSON, secret) || strings.Contains(badErr, secret) {
			t.Fatalf("secret %q leaked on invalid target:\nstdout=%s\nstderr=%s", secret, badJSON, badErr)
		}
	}

	// 2. --warn-days 0 disables expiry warning for short-lived certs.
	code, zeroWarnOut, _ := runInProcess(t, "https://127.0.0.1:"+shortCertPort, "--cacert", shortCertRoot, "--no-proxy", "--warn-days", "0", "--short", "--no-color")
	if code != diag.ExitOK {
		t.Fatalf("--warn-days 0 exit=%d, want 0:\n%s", code, zeroWarnOut)
	}

	// 3. --compare --short prints compact diff lines, and saved CompareReport is rejected as single-target snapshot.
	okPort, okRoot, stopOK := startCLITestPKIServer(t, false, 90)
	defer stopOK()
	cmpSnap := filepath.Join(t.TempDir(), "compare-diff.json")
	code, cmpShort, _ := runInProcess(t, "https://127.0.0.1:"+okPort, "--compare", "https://127.0.0.1:"+shortCertPort, "--cacert", okRoot, "--no-proxy", "--short", "--no-color", "-o", cmpSnap)
	if code != diag.ExitTLS && code != diag.ExitWarn {
		t.Fatalf("--compare --short unexpected exit=%d:\n%s", code, cmpShort)
	}
	if !strings.Contains(cmpShort, "primary:") || !strings.Contains(cmpShort, "diff:") {
		t.Fatalf("--compare --short output unexpected:\n%s", cmpShort)
	}
	code, _, _ = runInProcess(t, cmpSnap, "--json")
	if code != diag.ExitUsage {
		t.Fatalf("loading CompareReport as single-target snapshot should exit 2, got %d", code)
	}

	// 4. CORS preflight failure takes precedence over unauthenticated 401/405 HTTP 4xx,
	// Cookie header enables credentialed CORS check, POST 302 rewrites to GET with warning,
	// and 403 body preview is surfaced in JSON.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/graphql":
				if r.Method == http.MethodOptions {
					w.Header().Set("Access-Control-Allow-Origin", "https://app.example")
					w.Header().Set("Access-Control-Allow-Methods", "POST")
					w.Header().Set("Access-Control-Allow-Headers", "Authorization")
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"missing token"}`)
			case "/redirect-post":
				if r.Method == http.MethodPost {
					http.Redirect(w, r, "/landed", http.StatusFound)
					return
				}
				w.WriteHeader(http.StatusMethodNotAllowed)
			case "/landed":
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "ok")
			default:
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"message":"Missing Authentication Token"}`)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	_, hp, _ := net.SplitHostPort(ln.Addr().String())

	// Missing Content-Type in Allow-Headers + 401 on POST -> should report ExitCORS (7), not ExitHTTP (6)!
	code, corsOut, _ := runInProcess(t, "http://127.0.0.1:"+hp+"/graphql", "--origin", "https://app.example", "--cors-method", "POST", "--cors-headers", "Authorization, Content-Type", "--no-proxy", "--short", "--no-color")
	if code != diag.ExitCORS || !strings.Contains(corsOut, "cors_header_not_allowed") {
		t.Fatalf("expected ExitCORS=7 cors_header_not_allowed, got code=%d:\n%s", code, corsOut)
	}

	// Cookie header triggers credentialed CORS requirement (cors_missing_acac).
	code, cookieCorsOut, _ := runInProcess(t, "http://127.0.0.1:"+hp+"/graphql", "--origin", "https://app.example", "--cors-method", "POST", "-H", "Cookie: sid=secret", "--no-proxy", "--short", "--no-color")
	if code != diag.ExitCORS || !strings.Contains(cookieCorsOut, "cors_missing_acac") {
		t.Fatalf("expected ExitCORS=7 cors_missing_acac, got code=%d:\n%s", code, cookieCorsOut)
	}

	// POST 302 redirect rewrites to GET, lands 200 OK, emits post_redirect_to_get warning (exit=1), and shows final URL in --short.
	code, postRedirOut, _ := runInProcess(t, "http://127.0.0.1:"+hp+"/redirect-post", "-X", "POST", "--no-proxy", "--short", "--no-color")
	if code != diag.ExitWarn || !strings.Contains(postRedirOut, "post_redirect_to_get") || !strings.Contains(postRedirOut, "final:") {
		t.Fatalf("POST 302 redirect unexpected: code=%d\n%s", code, postRedirOut)
	}

	// 403 JSON error includes response_preview.
	code, previewJSON, _ := runInProcess(t, "http://127.0.0.1:"+hp+"/denied", "--no-proxy", "--json")
	if code != diag.ExitHTTP || !strings.Contains(previewJSON, "Missing Authentication Token") {
		t.Fatalf("expected 403 response_preview in JSON: code=%d\n%s", code, previewJSON)
	}
}

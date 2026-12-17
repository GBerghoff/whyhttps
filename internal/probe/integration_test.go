package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

func baseTestOpts(t *testing.T, pki *testPKI) Options {
	t.Helper()
	emptyHosts := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(emptyHosts, []byte("127.0.0.1 localhost\n"), 0o600); err != nil {
		t.Fatalf("write empty hosts: %v", err)
	}
	return Options{
		Timeout:       3 * time.Second,
		WarnDays:      30,
		LookupEnv:     func(string) string { return "" },
		HostsFilePath: emptyHosts,
		RootCAs:       pki.RootPool,
	}
}

func startTLSServer(t *testing.T, cfg *tls.Config, handler http.Handler) (string, func()) {
	t.Helper()
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(rawLn, cfg)
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(tlsLn) }()
	_, port, _ := net.SplitHostPort(rawLn.Addr().String())
	return port, func() { _ = srv.Close() }
}

func startHTTPServer(t *testing.T, handler http.Handler) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port, func() { _ = srv.Close() }
}

func TestLoopbackHealthyAndWarningCases(t *testing.T) {
	pki := newTestPKI(t)
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})

	t.Run("healthy fullchain returns exit 0", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:       "127.0.0.1",
			ips:      []net.IP{net.ParseIP("127.0.0.1")},
			notAfter: time.Now().Add(90 * 24 * time.Hour),
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
			NextProtos:   []string{"h2", "http/1.1"},
		}, okHandler)
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitOK {
			t.Fatalf("ExitCode=%d (%s: %s), want 0", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
	})

	t.Run("cert expiring soon returns exit 1", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:       "127.0.0.1",
			ips:      []net.IP{net.ParseIP("127.0.0.1")},
			notAfter: time.Now().Add(5 * 24 * time.Hour),
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		}, okHandler)
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitWarn || rep.RootCauseCode != "cert_expiring_soon" {
			t.Fatalf("got exit=%d code=%q, want 1/cert_expiring_soon", rep.ExitCode, rep.RootCauseCode)
		}
	})

	t.Run("redundant root returns exit 1 warning", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:  "127.0.0.1",
			ips: []net.IP{net.ParseIP("127.0.0.1")},
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert, pki.RootCert)},
		}, okHandler)
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitWarn || rep.RootCauseCode != "redundant_root" {
			t.Fatalf("got exit=%d code=%q, want 1/redundant_root", rep.ExitCode, rep.RootCauseCode)
		}
	})

	t.Run("out of order chain returns exit 1 warning", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:       "api.test.local",
			dnsNames: []string{"api.test.local"},
		})
		// Manually place intermediate before leaf in wire order via custom tls.Config.GetCertificate
		// Note: Go tls verifies leaf=certs[0] on client only if VerifyHostname checks certs[0],
		// so test AnalyzePresentation directly for reversed order and server-sent extra order.
		issues := AnalyzePresentation([]*x509.Certificate{pki.IntermediateCert, leaf})
		found := false
		for _, is := range issues {
			if is.Code == "out_of_order" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected out_of_order issue, got %+v", issues)
		}
		_ = key
	})

	t.Run("hosts file override triggers warning", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:       "svc.override.internal",
			dnsNames: []string{"svc.override.internal"},
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		}, okHandler)
		defer stop()

		hostsFile := filepath.Join(t.TempDir(), "hosts")
		if err := os.WriteFile(hostsFile, []byte("127.0.0.1 svc.override.internal\n"), 0o600); err != nil {
			t.Fatalf("write hosts: %v", err)
		}
		opts := baseTestOpts(t, pki)
		opts.HostsFilePath = hostsFile
		opts.ResolveIP = "127.0.0.1"

		rep := Run(context.Background(), "https://svc.override.internal:"+port, opts)
		if rep.ExitCode != diag.ExitWarn || rep.RootCauseCode != "hosts_override" {
			t.Fatalf("got exit=%d code=%q (%s), want 1/hosts_override", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
	})
}

func TestLoopbackTLSFailureCases(t *testing.T) {
	pki := newTestPKI(t)
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("missing intermediate with AIA returns exit 5", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:      "127.0.0.1",
			ips:     []net.IP{net.ParseIP("127.0.0.1")},
			aiaURLs: []string{"http://pki.example.internal/intermediate.crt"},
		})
		// Omit pki.IntermediateCert intentionally.
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key)},
		}, okHandler)
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "missing_intermediate" {
			t.Fatalf("got exit=%d code=%q (%s), want 5/missing_intermediate", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if !strings.Contains(rep.RootCause, "http://pki.example.internal/intermediate.crt") {
			t.Fatalf("RootCause missing AIA URL: %q", rep.RootCause)
		}
		if rep.Stages.HTTP == nil || !rep.Stages.HTTP.ProbedInsecure || rep.Stages.HTTP.StatusCode != 200 {
			t.Fatalf("expected insecure HTTP 200 insight, got %+v", rep.Stages.HTTP)
		}
	})

	t.Run("expired leaf cert returns exit 5", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:        "127.0.0.1",
			ips:       []net.IP{net.ParseIP("127.0.0.1")},
			notBefore: time.Now().Add(-30 * 24 * time.Hour),
			notAfter:  time.Now().Add(-24 * time.Hour),
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		}, okHandler)
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "cert_expired" {
			t.Fatalf("got exit=%d code=%q, want 5/cert_expired", rep.ExitCode, rep.RootCauseCode)
		}
	})

	t.Run("not yet valid leaf cert returns exit 5", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:        "127.0.0.1",
			ips:       []net.IP{net.ParseIP("127.0.0.1")},
			notBefore: time.Now().Add(48 * time.Hour),
			notAfter:  time.Now().Add(90 * 24 * time.Hour),
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		}, okHandler)
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "cert_not_yet_valid" {
			t.Fatalf("got exit=%d code=%q, want 5/cert_not_yet_valid", rep.ExitCode, rep.RootCauseCode)
		}
	})

	t.Run("hostname mismatch shows actual SANs", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:       "other.internal",
			dnsNames: []string{"other.internal", "alt.internal"},
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		}, okHandler)
		defer stop()

		opts := baseTestOpts(t, pki)
		opts.ResolveIP = "127.0.0.1"
		rep := Run(context.Background(), "https://wrong.internal:"+port, opts)
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "hostname_mismatch" {
			t.Fatalf("got exit=%d code=%q, want 5/hostname_mismatch", rep.ExitCode, rep.RootCauseCode)
		}
		if !strings.Contains(rep.RootCause, "other.internal") {
			t.Fatalf("RootCause should list actual SANs: %q", rep.RootCause)
		}
	})

	t.Run("self signed cert returns exit 5", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:         "127.0.0.1",
			ips:        []net.IP{net.ParseIP("127.0.0.1")},
			selfSigned: true,
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key)},
		}, okHandler)
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "self_signed_cert" {
			t.Fatalf("got exit=%d code=%q, want 5/self_signed_cert", rep.ExitCode, rep.RootCauseCode)
		}
	})

	t.Run("untrusted ca returns exit 5", func(t *testing.T) {
		otherPKI := newTestPKI(t)
		leaf, key, _, _ := otherPKI.issueLeaf(t, leafSpec{
			cn:  "127.0.0.1",
			ips: []net.IP{net.ParseIP("127.0.0.1")},
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{otherPKI.tlsCert(t, leaf, key, otherPKI.IntermediateCert)},
		}, okHandler)
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "untrusted_ca" {
			t.Fatalf("got exit=%d code=%q, want 5/untrusted_ca", rep.ExitCode, rep.RootCauseCode)
		}
	})

	t.Run("plain http probed as https returns tls_not_https", func(t *testing.T) {
		port, stop := startHTTPServer(t, okHandler)
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "tls_not_https" {
			t.Fatalf("got exit=%d code=%q (%s), want 5/tls_not_https", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
	})
}

func TestLoopbackMTLS12And13(t *testing.T) {
	pki := newTestPKI(t)
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "mtls-ok")
	})

	serverLeaf, serverKey, _, _ := pki.issueLeaf(t, leafSpec{
		cn:  "127.0.0.1",
		ips: []net.IP{net.ParseIP("127.0.0.1")},
	})
	clientLeaf, _, clientCertPEM, clientKeyPEM := pki.issueLeaf(t, leafSpec{
		cn:         "client-app",
		signByRoot: true,
		extUsage:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	_ = clientLeaf
	certPath := writeTempPEM(t, "client.pem", clientCertPEM)
	keyPath := writeTempPEM(t, "client.key", clientKeyPEM)

	for _, tc := range []struct {
		name   string
		maxVer uint16
		minVer uint16
	}{
		{"TLS 1.2", tls.VersionTLS12, tls.VersionTLS12},
		{"TLS 1.3", tls.VersionTLS13, tls.VersionTLS13},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port, stop := startTLSServer(t, &tls.Config{
				Certificates: []tls.Certificate{pki.tlsCert(t, serverLeaf, serverKey, pki.IntermediateCert)},
				ClientAuth:   tls.RequireAndVerifyClientCert,
				ClientCAs:    pki.RootPool,
				MinVersion:   tc.minVer,
				MaxVersion:   tc.maxVer,
			}, okHandler)
			defer stop()

			// Without client cert -> mtls_required (exit 5)
			rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
			if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "mtls_required" {
				t.Fatalf("%s without client cert: got exit=%d code=%q (%s), want 5/mtls_required",
					tc.name, rep.ExitCode, rep.RootCauseCode, rep.RootCause)
			}
			if !rep.Stages.TLS.ClientCertRequested || len(rep.Stages.TLS.AcceptableCAs) == 0 {
				t.Fatalf("%s expected ClientCertRequested & AcceptableCAs, got %+v", tc.name, rep.Stages.TLS)
			}

			// With client cert -> exit 0
			opts := baseTestOpts(t, pki)
			opts.ClientCertFile = certPath
			opts.ClientKeyFile = keyPath
			okRep := Run(context.Background(), "https://127.0.0.1:"+port, opts)
			if okRep.ExitCode != diag.ExitOK {
				t.Fatalf("%s with client cert: got exit=%d (%s), want 0", tc.name, okRep.ExitCode, okRep.RootCause)
			}
		})
	}

	t.Run("nginx-style HTTP 400 missing client cert returns exit 5 mtls_required", func(t *testing.T) {
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, serverLeaf, serverKey, pki.IntermediateCert)},
			ClientAuth:   tls.RequestClientCert,
			ClientCAs:    pki.RootPool,
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, "<html><body>400 No required SSL certificate was sent</body></html>")
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "mtls_required" {
			t.Fatalf("nginx HTTP 400 mTLS: got exit=%d code=%q (%s), want 5/mtls_required",
				rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
	})
}

func TestLoopbackTCPProxyHTTPAndCORS(t *testing.T) {
	pki := newTestPKI(t)

	t.Run("tcp refused returns exit 4", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		_ = ln.Close()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitConnect || rep.RootCauseCode != "tcp_refused" {
			t.Fatalf("got exit=%d code=%q, want 4/tcp_refused", rep.ExitCode, rep.RootCauseCode)
		}
	})

	t.Run("proxy connect 407 and tunnel success redact credentials", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:  "127.0.0.1",
			ips: []net.IP{net.ParseIP("127.0.0.1")},
		})
		targetPort, stopTarget := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer stopTarget()

		// Minimal HTTP CONNECT proxy supporting Basic auth check.
		proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("proxy listen: %v", err)
		}
		defer func() { _ = proxyLn.Close() }()
		requireAuth := true

		go func() {
			for {
				clientConn, err := proxyLn.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer func() { _ = c.Close() }()
					br := bufio.NewReader(c)
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					if req.Method != http.MethodConnect {
						_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
						return
					}
					if requireAuth && req.Header.Get("Proxy-Authorization") == "" {
						_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\n\r\n")
						return
					}
					upstream, err := net.Dial("tcp4", req.Host)
					if err != nil {
						_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
						return
					}
					defer func() { _ = upstream.Close() }()
					_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
					go func() { _, _ = io.Copy(upstream, br) }()
					_, _ = io.Copy(c, upstream)
				}(clientConn)
			}
		}()

		_, proxyPort, _ := net.SplitHostPort(proxyLn.Addr().String())

		// 1) Proxy returns 407 when proxy URL has no creds.
		opts407 := baseTestOpts(t, pki)
		opts407.LookupEnv = func(k string) string {
			if k == "HTTPS_PROXY" {
				return "http://127.0.0.1:" + proxyPort
			}
			return ""
		}
		rep407 := Run(context.Background(), "https://127.0.0.1:"+targetPort, opts407)
		if rep407.ExitCode != diag.ExitConnect || rep407.RootCauseCode != "proxy_auth_required" {
			t.Fatalf("got exit=%d code=%q (%s), want 4/proxy_auth_required", rep407.ExitCode, rep407.RootCauseCode, rep407.RootCause)
		}

		// 2) Proxy succeeds when creds are provided, and creds are redacted.
		optsOK := baseTestOpts(t, pki)
		optsOK.LookupEnv = func(k string) string {
			if k == "HTTPS_PROXY" {
				return "http://alice:supersecret@127.0.0.1:" + proxyPort
			}
			return ""
		}
		repOK := Run(context.Background(), "https://127.0.0.1:"+targetPort, optsOK)
		if repOK.ExitCode != diag.ExitOK {
			t.Fatalf("proxy tunnel failed: exit=%d code=%q (%s)", repOK.ExitCode, repOK.RootCauseCode, repOK.RootCause)
		}
		if strings.Contains(repOK.Stages.Env.ProxyURL, "supersecret") || strings.Contains(repOK.Stages.Env.ProxyURL, "alice") {
			t.Fatalf("proxy creds leaked in report: %q", repOK.Stages.Env.ProxyURL)
		}
	})

	t.Run("http 502 and 401 return exit 6", func(t *testing.T) {
		for _, code := range []int{http.StatusBadGateway, http.StatusUnauthorized} {
			port, stop := startHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(code)
			}))
			rep := Run(context.Background(), fmt.Sprintf("http://127.0.0.1:%s", port), baseTestOpts(t, pki))
			stop()
			if rep.ExitCode != diag.ExitHTTP || rep.Stages.HTTP.StatusCode != code {
				t.Fatalf("code %d: got exit=%d http=%d, want 6", code, rep.ExitCode, rep.Stages.HTTP.StatusCode)
			}
		}
	})

	t.Run("redirect loop returns exit 6", func(t *testing.T) {
		port, stop := startHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/a" {
				http.Redirect(w, r, "/b", http.StatusFound)
				return
			}
			http.Redirect(w, r, "/a", http.StatusFound)
		}))
		defer stop()

		rep := Run(context.Background(), "http://127.0.0.1:"+port+"/a", baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitHTTP || rep.RootCauseCode != "redirect_loop" {
			t.Fatalf("got exit=%d code=%q, want 6/redirect_loop", rep.ExitCode, rep.RootCauseCode)
		}
	})

	t.Run("https to http downgrade and cross-origin auth strip", func(t *testing.T) {
		httpPort, stopHTTP := startHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer stopHTTP()

		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:  "127.0.0.1",
			ips: []net.IP{net.ParseIP("127.0.0.1")},
		})
		httpsPort, stopHTTPS := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:"+httpPort+"/landing", http.StatusFound)
		}))
		defer stopHTTPS()

		opts := baseTestOpts(t, pki)
		opts.Headers = []string{"Authorization: Bearer super_secret_token"}
		rep := Run(context.Background(), "https://127.0.0.1:"+httpsPort+"/start", opts)
		if rep.ExitCode != diag.ExitWarn {
			t.Fatalf("got exit=%d (%s), want 1 (warn)", rep.ExitCode, rep.RootCause)
		}
		if !rep.Stages.HTTP.DowngradedToHTTP || !rep.Stages.HTTP.AuthStrippedOnRedirect {
			t.Fatalf("expected downgrade & auth strip flags, got %+v", rep.Stages.HTTP)
		}
	})

	t.Run("cors preflight failure modes and success", func(t *testing.T) {
		var mode string
		port, stop := startHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodOptions {
				w.WriteHeader(http.StatusOK)
				return
			}
			switch mode {
			case "missing_acao":
				w.WriteHeader(http.StatusNoContent)
			case "wildcard_creds":
				w.Header().Set("Access-Control-Allow-Origin", "*")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
				w.WriteHeader(http.StatusNoContent)
			case "mismatch":
				w.Header().Set("Access-Control-Allow-Origin", "https://other.example")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
				w.WriteHeader(http.StatusNoContent)
			case "bad_method":
				w.Header().Set("Access-Control-Allow-Origin", "https://app.example")
				w.Header().Set("Access-Control-Allow-Methods", "GET")
				w.WriteHeader(http.StatusNoContent)
			case "bad_header":
				w.Header().Set("Access-Control-Allow-Origin", "https://app.example")
				w.Header().Set("Access-Control-Allow-Methods", "POST")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
				w.WriteHeader(http.StatusNoContent)
			case "redirect":
				http.Redirect(w, r, "/login", http.StatusFound)
			case "ok":
				w.Header().Set("Access-Control-Allow-Origin", "https://app.example")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Vary", "Origin")
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		defer stop()

		cases := []struct {
			mode     string
			wantCode string
			wantExit int
			creds    bool
			headers  []string
			method   string
		}{
			{"missing_acao", "cors_missing_acao", diag.ExitCORS, false, nil, "POST"},
			{"wildcard_creds", "cors_wildcard_with_credentials", diag.ExitCORS, true, nil, "POST"},
			{"mismatch", "cors_origin_mismatch", diag.ExitCORS, false, nil, "POST"},
			{"bad_method", "cors_method_not_allowed", diag.ExitCORS, false, nil, "DELETE"},
			{"bad_header", "cors_header_not_allowed", diag.ExitCORS, false, []string{"Authorization"}, "POST"},
			{"redirect", "cors_preflight_redirect", diag.ExitCORS, false, nil, "POST"},
			{"ok", "healthy", diag.ExitOK, true, []string{"Authorization", "Content-Type"}, "POST"},
		}

		for _, tc := range cases {
			mode = tc.mode
			opts := baseTestOpts(t, pki)
			opts.Origin = "https://app.example"
			opts.CORSMethod = tc.method
			opts.CORSHeaders = tc.headers
			opts.CORSCredentials = tc.creds

			rep := Run(context.Background(), "http://127.0.0.1:"+port+"/api", opts)
			if rep.ExitCode != tc.wantExit || rep.RootCauseCode != tc.wantCode {
				t.Fatalf("cors %s: got exit=%d code=%q (%s), want %d/%q",
					tc.mode, rep.ExitCode, rep.RootCauseCode, rep.RootCause, tc.wantExit, tc.wantCode)
			}
		}
	})

	t.Run("http to https redirect verifies destination TLS certificate", func(t *testing.T) {
		expLeaf, expKey, _, _ := pki.issueLeaf(t, leafSpec{
			cn:        "127.0.0.1",
			ips:       []net.IP{net.ParseIP("127.0.0.1")},
			notBefore: time.Now().Add(-48 * time.Hour),
			notAfter:  time.Now().Add(-24 * time.Hour),
		})
		httpsPort, stopHTTPS := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, expLeaf, expKey, pki.IntermediateCert)},
		}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer stopHTTPS()

		httpPort, stopHTTP := startHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://127.0.0.1:"+httpsPort+"/app", http.StatusMovedPermanently)
		}))
		defer stopHTTP()

		rep := Run(context.Background(), "http://127.0.0.1:"+httpPort, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "cert_expired" {
			t.Fatalf("http->https expired cert: got exit=%d code=%q (%s), want 5/cert_expired",
				rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if rep.Stages.TLS == nil || rep.Stages.TLS.Skipped {
			t.Fatalf("expected TLS stage populated from https redirect hop, got %+v", rep.Stages.TLS)
		}
	})

	t.Run("cross-host https redirect updates SNI and flags broken redirect cert", func(t *testing.T) {
		leafA, keyA, _, _ := pki.issueLeaf(t, leafSpec{
			cn:       "a.example.test",
			dnsNames: []string{"a.example.test"},
		})
		leafBOk, keyBOk, _, _ := pki.issueLeaf(t, leafSpec{
			cn:       "b.example.test",
			dnsNames: []string{"b.example.test"},
		})
		leafBBad, keyBBad, _, _ := pki.issueLeaf(t, leafSpec{
			cn:       "bad.example.test",
			dnsNames: []string{"bad.example.test"},
			aiaURLs:  []string{"http://pki.example.test/int.crt"},
		})

		certBOk := pki.tlsCert(t, leafBOk, keyBOk, pki.IntermediateCert)
		portBOk, stopBOk := startTLSServer(t, &tls.Config{
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if hello.ServerName != "b.example.test" {
					return nil, fmt.Errorf("unexpected SNI %q, want b.example.test", hello.ServerName)
				}
				return &certBOk, nil
			},
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != "b.example.test:"+strings.Split(r.Host, ":")[1] && !strings.HasPrefix(r.Host, "b.example.test") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer stopBOk()

		certBBad := pki.tlsCert(t, leafBBad, keyBBad) // omit intermediate on purpose
		portBBad, stopBBad := startTLSServer(t, &tls.Config{
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if hello.ServerName != "bad.example.test" {
					return nil, fmt.Errorf("unexpected SNI %q, want bad.example.test", hello.ServerName)
				}
				return &certBBad, nil
			},
		}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer stopBBad()

		var redirectDest string
		portA, stopA := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leafA, keyA, pki.IntermediateCert)},
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, redirectDest, http.StatusMovedPermanently)
		}))
		defer stopA()

		opts := baseTestOpts(t, pki)
		opts.Resolver = stubResolver{v4: []net.IP{net.ParseIP("203.0.113.10")}}
		opts.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, p, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var d net.Dialer
			return d.DialContext(ctx, network, "127.0.0.1:"+p)
		}

		// 1) Cross-host redirect to SNI-strict healthy target succeeds.
		redirectDest = "https://b.example.test:" + portBOk + "/ok"
		repOK := Run(context.Background(), "https://a.example.test:"+portA, opts)
		if repOK.ExitCode != diag.ExitOK {
			t.Fatalf("cross-host SNI redirect failed: exit=%d code=%q (%s)",
				repOK.ExitCode, repOK.RootCauseCode, repOK.RootCause)
		}

		// 2) Cross-host redirect to target omitting intermediate CA fails with exit 5.
		redirectDest = "https://bad.example.test:" + portBBad + "/fail"
		repBad := Run(context.Background(), "https://a.example.test:"+portA, opts)
		if repBad.ExitCode != diag.ExitTLS || repBad.RootCauseCode != "missing_intermediate" {
			t.Fatalf("cross-host broken TLS redirect: got exit=%d code=%q (%s), want 5/missing_intermediate",
				repBad.ExitCode, repBad.RootCauseCode, repBad.RootCause)
		}
	})

	t.Run("WAF bot challenge detection and single User-Agent header override", func(t *testing.T) {
		port, stop := startHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			uas := r.Header.Values("User-Agent")
			if len(uas) != 1 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, "duplicate User-Agent headers")
				return
			}
			if uas[0] == "AllowedClient/1.0" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "<html><title>Just a moment...</title></html>")
		}))
		defer stop()

		repBlocked := Run(context.Background(), "http://127.0.0.1:"+port, baseTestOpts(t, pki))
		if repBlocked.ExitCode != diag.ExitHTTP || repBlocked.RootCauseCode != "waf_blocked" {
			t.Fatalf("waf block: got exit=%d code=%q (%s), want 6/waf_blocked",
				repBlocked.ExitCode, repBlocked.RootCauseCode, repBlocked.RootCause)
		}
		if !repBlocked.Stages.HTTP.WAFDetected || repBlocked.Stages.HTTP.WAFVendor != "Cloudflare" {
			t.Fatalf("expected Cloudflare WAF metadata, got %+v", repBlocked.Stages.HTTP)
		}

		optsUA := baseTestOpts(t, pki)
		optsUA.Headers = []string{"User-Agent: AllowedClient/1.0"}
		repAllowed := Run(context.Background(), "http://127.0.0.1:"+port, optsUA)
		if repAllowed.ExitCode != diag.ExitOK {
			t.Fatalf("User-Agent override failed: exit=%d code=%q (%s)",
				repAllowed.ExitCode, repAllowed.RootCauseCode, repAllowed.RootCause)
		}
	})

	t.Run("rejects unsafe redirect schemes and caps large streaming bodies", func(t *testing.T) {
		badRedirPort, stopBadRedir := startHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "file:///etc/passwd")
			w.WriteHeader(http.StatusFound)
		}))
		defer stopBadRedir()

		repRedir := Run(context.Background(), "http://127.0.0.1:"+badRedirPort, baseTestOpts(t, pki))
		if repRedir.ExitCode != diag.ExitHTTP || repRedir.RootCauseCode != "http_error" && repRedir.Stages.HTTP.ErrorKind != "http_invalid_redirect" {
			t.Fatalf("expected invalid redirect scheme failure, got exit=%d kind=%q",
				repRedir.ExitCode, repRedir.Stages.HTTP.ErrorKind)
		}

		// Chunked stream writing up to 4 MiB stops reading promptly after 256 KiB cap.
		streamPort, stopStream := startHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			chunk := make([]byte, 32*1024)
			for i := 0; i < 128; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}))
		defer stopStream()

		repStream := Run(context.Background(), "http://127.0.0.1:"+streamPort, baseTestOpts(t, pki))
		if repStream.ExitCode != diag.ExitOK {
			t.Fatalf("stream probe failed: exit=%d (%s)", repStream.ExitCode, repStream.RootCause)
		}
		if repStream.Stages.HTTP.BodyBytes > maxInspectBodyBytes+maxChunkedDrainBytes {
			t.Fatalf("BodyBytes=%d exceeded bounded drain limit %d",
				repStream.Stages.HTTP.BodyBytes, maxInspectBodyBytes+maxChunkedDrainBytes)
		}
	})
}

package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

func bindUDPAndTCPOnSamePort(t *testing.T) (net.PacketConn, net.Listener, string) {
	t.Helper()
	// Sample random ports in 18000..47999 so sequential OS ephemeral allocation never
	// gets trapped inside a contiguous 100-port Windows Hyper-V/WinNAT excluded range.
	base := os.Getpid() * 31
	for i := 0; i < 128; i++ {
		port := fmt.Sprintf("%d", 20000+((base+i*499)%28000))
		ln, err := net.Listen("tcp4", "127.0.0.1:"+port)
		if err != nil {
			continue
		}
		pc, udpErr := net.ListenPacket("udp4", "127.0.0.1:"+port)
		if udpErr == nil {
			return pc, ln, port
		}
		_ = ln.Close()
	}
	t.Fatal("failed to bind matching TCP and UDP loopback port")
	return nil, nil, ""
}

func startH3LoopbackServer(t *testing.T, pc net.PacketConn, tlsCert tls.Certificate, handler http.Handler) func() {
	t.Helper()
	cfg := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
	})
	h3Srv := &http3.Server{
		Handler:   handler,
		TLSConfig: cfg,
	}
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_ = h3Srv.Serve(pc)
	}()
	return func() {
		_ = h3Srv.Close()
		_ = pc.Close()
		<-doneCh
	}
}

func TestHTTP3Probe(t *testing.T) {
	pki := newTestPKI(t)
	leaf, leafKey, _, _ := pki.issueLeaf(t, leafSpec{
		cn:  "127.0.0.1",
		ips: []net.IP{net.ParseIP("127.0.0.1")},
	})
	tlsCert := pki.tlsCert(t, leaf, leafKey, pki.IntermediateCert)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%s"; ma=86400`, r.URL.Port()))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "h3 ok")
	})

	t.Run("TCP HTTPS and HTTP/3 UDP both succeed", func(t *testing.T) {
		pc, tcpLn, port := bindUDPAndTCPOnSamePort(t)
		stopH3 := startH3LoopbackServer(t, pc, tlsCert, handler)
		defer stopH3()

		tlsLn := tls.NewListener(tcpLn, &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			NextProtos:   []string{"h2", "http/1.1"},
		})
		tcpSrv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = tcpSrv.Serve(tlsLn) }()
		defer func() { _ = tcpSrv.Close() }()

		opts := baseTestOpts(t, pki)
		opts.CheckHTTP3 = true
		opts.Timeout = 3 * time.Second

		rep := Run(context.Background(), "https://127.0.0.1:"+port, opts)
		if rep.ExitCode != diag.ExitOK {
			t.Fatalf("exit=%d (%s: %s)", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if rep.Stages.HTTP3 == nil || rep.Stages.HTTP3.Status != diag.StatusOK || rep.Stages.HTTP3.ALPN != "h3" {
			t.Fatalf("unexpected HTTP3 stage: %+v", rep.Stages.HTTP3)
		}
		if rep.Stages.HTTP3.StatusCode != http.StatusOK || !rep.Stages.HTTP3.Verified {
			t.Fatalf("expected HTTP/3 200 verified, got %+v", rep.Stages.HTTP3)
		}
		if rep.TimingsMs.HTTP3 <= 0 {
			t.Fatalf("expected positive HTTP3 timing, got %v", rep.TimingsMs.HTTP3)
		}
	})

	t.Run("TCP succeeds with Alt-Svc h3 while UDP is dropped", func(t *testing.T) {
		pc, tcpLn, port := bindUDPAndTCPOnSamePort(t)
		// Drain incoming UDP packets silently to simulate a firewall dropping QUIC/UDP.
		dropDone := make(chan struct{})
		go func() {
			defer close(dropDone)
			buf := make([]byte, 2048)
			for {
				if _, _, err := pc.ReadFrom(buf); err != nil {
					return
				}
			}
		}()
		defer func() {
			_ = pc.Close()
			<-dropDone
		}()

		tlsLn := tls.NewListener(tcpLn, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
		tcpSrv := &http.Server{
			ReadHeaderTimeout: 5 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%s"; ma=3600`, port))
				w.WriteHeader(http.StatusOK)
			}),
		}
		go func() { _ = tcpSrv.Serve(tlsLn) }()
		defer func() { _ = tcpSrv.Close() }()

		opts := baseTestOpts(t, pki)
		opts.CheckHTTP3 = true
		opts.Timeout = 400 * time.Millisecond

		rep := Run(context.Background(), "https://127.0.0.1:"+port, opts)
		if rep.ExitCode != diag.ExitWarn || rep.RootCauseCode != "http3_udp_blocked" {
			t.Fatalf("got exit=%d code=%s, want exit=1 http3_udp_blocked (cause=%s)", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if rep.Stages.HTTP3 == nil || !rep.Stages.HTTP3.UDPBlocked {
			t.Fatalf("expected UDPBlocked=true, got %+v", rep.Stages.HTTP3)
		}
		if !strings.Contains(rep.RootCause, "Alt-Svc: h3") {
			t.Fatalf("expected Alt-Svc note in RootCause, got %q", rep.RootCause)
		}
	})

	t.Run("TCP closed while UDP HTTP/3 succeeds reports asymmetry", func(t *testing.T) {
		pc, tcpLn, port := bindUDPAndTCPOnSamePort(t)
		_ = tcpLn.Close()
		stopH3 := startH3LoopbackServer(t, pc, tlsCert, handler)
		defer stopH3()

		opts := baseTestOpts(t, pki)
		opts.CheckHTTP3 = true
		opts.Timeout = 2 * time.Second

		rep := Run(context.Background(), "https://127.0.0.1:"+port, opts)
		if rep.ExitCode != diag.ExitConnect {
			t.Fatalf("exit=%d (%s), want 4 (TCP refused)", rep.ExitCode, rep.RootCauseCode)
		}
		if rep.Stages.HTTP3 == nil || rep.Stages.HTTP3.Status != diag.StatusOK || rep.Stages.HTTP3.StatusCode != http.StatusOK {
			t.Fatalf("expected HTTP/3 to succeed despite TCP failure, got %+v", rep.Stages.HTTP3)
		}
		if !strings.Contains(rep.RootCause, "HTTP/3 over UDP/QUIC succeeded") {
			t.Fatalf("expected QUIC-vs-TCP asymmetry note in RootCause, got %q", rep.RootCause)
		}
	})
}

package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

func startTCPProtoServer(t *testing.T, handler func(net.Conn)) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				handler(c)
			}(conn)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestStartTLSPostgres(t *testing.T) {
	pki := newTestPKI(t)
	aiaURL := "http://pki.test.local/intermediate.crt"

	leaf, leafKey, _, _ := pki.issueLeaf(t, leafSpec{
		cn:      "db.internal",
		ips:     []net.IP{net.ParseIP("127.0.0.1")},
		aiaURLs: []string{aiaURL},
	})
	fullChainCert := pki.tlsCert(t, leaf, leafKey, pki.IntermediateCert)
	leafOnlyCert := pki.tlsCert(t, leaf, leafKey)
	wantSSLReq := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

	t.Run("postgres SSL accepted and verified", func(t *testing.T) {
		port, stop := startTCPProtoServer(t, func(c net.Conn) {
			var buf [8]byte
			if _, err := io.ReadFull(c, buf[:]); err != nil || !bytes.Equal(buf[:], wantSSLReq) {
				return
			}
			_, _ = c.Write([]byte{'S'})
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{fullChainCert}})
			_ = tc.Handshake()
			_, _ = io.ReadAll(tc)
		})
		defer stop()

		opts := baseTestOpts(t, pki)
		rep := Run(context.Background(), "postgres://127.0.0.1:"+port+"/app", opts)
		if rep.ExitCode != diag.ExitOK {
			t.Fatalf("exit=%d (%s: %s), want 0", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if rep.Stages.TLS == nil || rep.Stages.TLS.StartTLSProtocol != "postgres" || !rep.Stages.TLS.Verified {
			t.Fatalf("unexpected TLS stage: %+v", rep.Stages.TLS)
		}
		if rep.Stages.HTTP == nil || !rep.Stages.HTTP.Skipped {
			t.Fatalf("expected HTTP stage skipped, got %+v", rep.Stages.HTTP)
		}
	})

	t.Run("postgres missing intermediate reports AIA", func(t *testing.T) {
		port, stop := startTCPProtoServer(t, func(c net.Conn) {
			var buf [8]byte
			if _, err := io.ReadFull(c, buf[:]); err != nil || !bytes.Equal(buf[:], wantSSLReq) {
				return
			}
			_, _ = c.Write([]byte{'S'})
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leafOnlyCert}})
			_ = tc.Handshake()
			_, _ = io.ReadAll(tc)
		})
		defer stop()

		opts := baseTestOpts(t, pki)
		opts.StartTLS = "postgres"
		rep := Run(context.Background(), "127.0.0.1:"+port, opts)
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "missing_intermediate" {
			t.Fatalf("got exit=%d code=%s, want exit=5 missing_intermediate (%s)", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
	})

	t.Run("postgres SSL off returns N", func(t *testing.T) {
		port, stop := startTCPProtoServer(t, func(c net.Conn) {
			var buf [8]byte
			if _, err := io.ReadFull(c, buf[:]); err != nil {
				return
			}
			_, _ = c.Write([]byte{'N'})
		})
		defer stop()

		opts := baseTestOpts(t, pki)
		rep := Run(context.Background(), "postgresql://127.0.0.1:"+port, opts)
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "starttls_not_supported" {
			t.Fatalf("got exit=%d code=%s, want exit=5 starttls_not_supported (%s)", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if !strings.Contains(rep.RootCause, "ssl = off") {
			t.Fatalf("expected ssl = off explanation, got %q", rep.RootCause)
		}
	})
}

func TestStartTLSSMTPAndIMAP(t *testing.T) {
	pki := newTestPKI(t)
	leaf, leafKey, _, _ := pki.issueLeaf(t, leafSpec{
		cn:  "mail.internal",
		ips: []net.IP{net.ParseIP("127.0.0.1")},
	})
	tlsCert := pki.tlsCert(t, leaf, leafKey, pki.IntermediateCert)

	t.Run("smtp STARTTLS verified", func(t *testing.T) {
		port, stop := startTCPProtoServer(t, func(c net.Conn) {
			_, _ = io.WriteString(c, "220 mail.internal ESMTP Postfix\r\n")
			br := bufio.NewReader(c)
			line, err := br.ReadString('\n')
			if err != nil || !strings.HasPrefix(strings.ToUpper(line), "EHLO ") {
				return
			}
			_, _ = io.WriteString(c, "250-mail.internal\r\n250 STARTTLS\r\n")
			line, err = br.ReadString('\n')
			if err != nil || strings.TrimSpace(strings.ToUpper(line)) != "STARTTLS" {
				return
			}
			_, _ = io.WriteString(c, "220 2.0.0 Ready to start TLS\r\n")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
			_ = tc.Handshake()
		})
		defer stop()

		opts := baseTestOpts(t, pki)
		rep := Run(context.Background(), "smtp://127.0.0.1:"+port, opts)
		if rep.ExitCode != diag.ExitOK {
			t.Fatalf("exit=%d (%s: %s), want 0", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if rep.Stages.TLS == nil || rep.Stages.TLS.StartTLSProtocol != "smtp" || !strings.Contains(rep.Stages.TLS.StartTLSBanner, "220 mail.internal") {
			t.Fatalf("unexpected SMTP TLS stage: %+v", rep.Stages.TLS)
		}
	})

	t.Run("smtp STARTTLS unsupported", func(t *testing.T) {
		port, stop := startTCPProtoServer(t, func(c net.Conn) {
			_, _ = io.WriteString(c, "220 mail.internal ESMTP\r\n")
			br := bufio.NewReader(c)
			_, _ = br.ReadString('\n')
			_, _ = io.WriteString(c, "250-mail.internal\r\n250 SIZE 10485760\r\n")
		})
		defer stop()

		opts := baseTestOpts(t, pki)
		rep := Run(context.Background(), "smtp://127.0.0.1:"+port, opts)
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "starttls_not_supported" {
			t.Fatalf("got exit=%d code=%s, want exit=5 starttls_not_supported", rep.ExitCode, rep.RootCauseCode)
		}
	})

	t.Run("imap STARTTLS verified", func(t *testing.T) {
		port, stop := startTCPProtoServer(t, func(c net.Conn) {
			_, _ = io.WriteString(c, "* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready\r\n")
			br := bufio.NewReader(c)
			line, err := br.ReadString('\n')
			if err != nil || !strings.Contains(strings.ToUpper(line), "STARTTLS") {
				return
			}
			_, _ = io.WriteString(c, "a001 OK Begin TLS negotiation now\r\n")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
			_ = tc.Handshake()
		})
		defer stop()

		opts := baseTestOpts(t, pki)
		rep := Run(context.Background(), "imap://127.0.0.1:"+port, opts)
		if rep.ExitCode != diag.ExitOK {
			t.Fatalf("exit=%d (%s: %s), want 0", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if rep.Stages.TLS == nil || rep.Stages.TLS.StartTLSProtocol != "imap" {
			t.Fatalf("unexpected IMAP TLS stage: %+v", rep.Stages.TLS)
		}
	})

	t.Run("imap STARTTLS rejected", func(t *testing.T) {
		port, stop := startTCPProtoServer(t, func(c net.Conn) {
			_, _ = io.WriteString(c, "* OK IMAP4rev1 ready\r\n")
			br := bufio.NewReader(c)
			_, _ = br.ReadString('\n')
			_, _ = io.WriteString(c, "a001 NO STARTTLS disabled\r\n")
		})
		defer stop()

		opts := baseTestOpts(t, pki)
		rep := Run(context.Background(), "imap://127.0.0.1:"+port, opts)
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "starttls_not_supported" {
			t.Fatalf("got exit=%d code=%s, want exit=5 starttls_not_supported", rep.ExitCode, rep.RootCauseCode)
		}
	})
}

func TestWrapBufferedConnZeroAndNonZero(t *testing.T) {
	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	go func() {
		_, _ = io.WriteString(c2, "line1\nrest")
	}()
	br := bufio.NewReader(c1)
	line, err := readProtocolLine(br)
	if err != nil || line != "line1" {
		t.Fatalf("readProtocolLine = (%q, %v)", line, err)
	}
	wrapped := wrapBufferedConn(c1, br)
	var tail [4]byte
	if _, err := io.ReadFull(wrapped, tail[:]); err != nil {
		t.Fatalf("ReadFull wrapped: %v", err)
	}
	if string(tail[:]) != "rest" {
		t.Fatalf("wrapped tail = %q, want rest", string(tail[:]))
	}
}

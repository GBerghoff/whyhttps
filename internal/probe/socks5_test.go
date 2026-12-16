package probe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

func startLoopbackSOCKS5(t *testing.T, wantUser, wantPass string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks5 listen: %v", err)
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5Conn(c, wantUser, wantPass)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}

func handleSOCKS5Conn(c net.Conn, wantUser, wantPass string) {
	defer func() { _ = c.Close() }()

	// 1) Greeting: VER, NMETHODS, METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}

	if wantUser != "" {
		hasUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02})

		// RFC 1929 username/password subnegotiation.
		verLen := make([]byte, 2)
		if _, err := io.ReadFull(c, verLen); err != nil {
			return
		}
		user := make([]byte, int(verLen[1]))
		if _, err := io.ReadFull(c, user); err != nil {
			return
		}
		pLen := make([]byte, 1)
		if _, err := io.ReadFull(c, pLen); err != nil {
			return
		}
		pass := make([]byte, int(pLen[0]))
		if _, err := io.ReadFull(c, pass); err != nil {
			return
		}
		if string(user) != wantUser || string(pass) != wantPass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x00})
	}

	// 2) Request: VER, CMD, RSV, ATYP
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(c, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		name := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, name); err != nil {
			return
		}
		host = string(name)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(c, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(portBuf)))
	if host == "loopback.e2e.internal" {
		host = "127.0.0.1"
	}

	upstream, err := net.Dial("tcp4", net.JoinHostPort(host, port))
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = upstream.Close() }()

	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	go func() { _, _ = io.Copy(upstream, c) }()
	_, _ = io.Copy(c, upstream)
}

func TestLoopbackSOCKS5Proxy(t *testing.T) {
	pki := newTestPKI(t)
	leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
		cn:       "loopback.e2e.internal",
		dnsNames: []string{"loopback.e2e.internal"},
		ips:      []net.IP{net.ParseIP("127.0.0.1")},
	})
	httpsPort, stopServer := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		NextProtos:   []string{"h2", "http/1.1"},
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "via-socks5")
	}))
	defer stopServer()

	t.Run("no-auth socks5 tunnel succeeds", func(t *testing.T) {
		socksAddr, stopSocks := startLoopbackSOCKS5(t, "", "")
		defer stopSocks()

		opts := baseTestOpts(t, pki)
		opts.ProxyURL = "socks5://" + socksAddr
		rep := Run(context.Background(), "https://127.0.0.1:"+httpsPort, opts)
		if rep.ExitCode != diag.ExitOK {
			t.Fatalf("got exit=%d (%s: %s), want 0", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if rep.Stages.Env.ProxyScheme != "socks5" || rep.Stages.TCP.ConnectedFamily != "socks5" {
			t.Fatalf("unexpected proxy metadata: env=%+v tcp=%+v", rep.Stages.Env, rep.Stages.TCP)
		}
	})

	t.Run("socks5 auth rejected returns exit 4 proxy_auth_required", func(t *testing.T) {
		socksAddr, stopSocks := startLoopbackSOCKS5(t, "alice", "s3cr3t")
		defer stopSocks()

		opts := baseTestOpts(t, pki)
		opts.ProxyURL = "socks5://alice:wrongpass@" + socksAddr
		rep := Run(context.Background(), "https://127.0.0.1:"+httpsPort, opts)
		if rep.ExitCode != diag.ExitConnect || rep.RootCauseCode != "proxy_auth_required" {
			t.Fatalf("got exit=%d code=%q (%s), want 4/proxy_auth_required", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if strings.Contains(rep.Stages.Env.ProxyURL, "wrongpass") {
			t.Fatalf("leaked proxy password in %q", rep.Stages.Env.ProxyURL)
		}
	})

	t.Run("socks5h via ALL_PROXY resolves host remotely and redacts creds", func(t *testing.T) {
		socksAddr, stopSocks := startLoopbackSOCKS5(t, "alice", "s3cr3t")
		defer stopSocks()

		opts := baseTestOpts(t, pki)
		opts.LookupEnv = func(k string) string {
			if k == "ALL_PROXY" {
				return "socks5h://alice:s3cr3t@" + socksAddr
			}
			return ""
		}
		rep := Run(context.Background(), "https://loopback.e2e.internal:"+httpsPort, opts)
		if rep.ExitCode != diag.ExitOK {
			t.Fatalf("got exit=%d (%s: %s), want 0", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if strings.Contains(rep.Stages.Env.ProxyURL, "s3cr3t") || strings.Contains(rep.Stages.Env.ProxyURL, "alice") {
			t.Fatalf("leaked proxy credentials in %q", rep.Stages.Env.ProxyURL)
		}
	})
}

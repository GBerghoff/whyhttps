package probe

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/target"
)

type stubResolver struct {
	cname string
	v4    []net.IP
	v6    []net.IP
	v4Err error
	v6Err error
}

func (s stubResolver) LookupCNAME(_ context.Context, _ string) (string, error) {
	return s.cname, nil
}

func (s stubResolver) LookupIP(_ context.Context, network, _ string) ([]net.IP, error) {
	if network == "ip4" {
		return s.v4, s.v4Err
	}
	return s.v6, s.v6Err
}

func TestRunDNSNXDOMAINAndTimeout(t *testing.T) {
	tgt, err := target.Parse("https://missing.internal", "")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	dnsStage, tcpStage, _ := RunDNSAndTCP(context.Background(), tgt, &ProxyDecision{}, Options{
		Resolver: stubResolver{
			v4Err: &net.DNSError{Err: "no such host", IsNotFound: true},
			v6Err: &net.DNSError{Err: "no such host", IsNotFound: true},
		},
	})

	if dnsStage.Status != diag.StatusFail || dnsStage.ErrorKind != "dns_nxdomain" {
		t.Fatalf("got status=%q kind=%q, want fail/dns_nxdomain", dnsStage.Status, dnsStage.ErrorKind)
	}
	if tcpStage.Status != diag.StatusSkip {
		t.Fatalf("TCP status = %q, want skip", tcpStage.Status)
	}

	dnsTimeout, _, _ := RunDNSAndTCP(context.Background(), tgt, &ProxyDecision{}, Options{
		Resolver: stubResolver{
			v4Err: &net.DNSError{Err: "i/o timeout", IsTimeout: true},
			v6Err: &net.DNSError{Err: "i/o timeout", IsTimeout: true},
		},
	})
	if dnsTimeout.ErrorKind != "dns_timeout" {
		t.Fatalf("ErrorKind = %q, want dns_timeout", dnsTimeout.ErrorKind)
	}
}

func TestRunTCPIPv6BlackholeFallsBackToIPv4(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	tgt, err := target.Parse("https://dualstack.internal:"+port, "")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	dnsStage, tcpStage, tcpTarget := RunDNSAndTCP(context.Background(), tgt, &ProxyDecision{}, Options{
		Timeout: 2 * time.Second,
		Resolver: stubResolver{
			v4: []net.IP{net.ParseIP("127.0.0.1")},
			v6: []net.IP{net.ParseIP("::1")},
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "tcp6" {
				return nil, &net.OpError{Op: "dial", Net: "tcp6", Err: errors.New("i/o timeout (simulated blackhole)")}
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})

	if dnsStage.Status != diag.StatusOK {
		t.Fatalf("DNS failed: %+v", dnsStage)
	}
	if tcpStage.Status != diag.StatusOK || tcpStage.ConnectedFamily != "ipv4" {
		t.Fatalf("TCP = %+v, want ipv4 connected", tcpStage)
	}
	if !tcpStage.IPv6Blackhole || !tcpStage.IPv6Fallback {
		t.Fatalf("expected IPv6Blackhole=true & IPv6Fallback=true, got %+v", tcpStage)
	}
	if tcpTarget == nil || tcpTarget.ConnectAddr == "" {
		t.Fatal("expected valid tcpTarget")
	}
}

package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	xproxy "golang.org/x/net/proxy"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/redact"
	"github.com/GBerghoff/whyhttps/internal/target"
)

// TCPTarget captures the concrete dialed endpoint and optional pre-dialed connection for reuse.
type TCPTarget struct {
	ConnectAddr   string
	ViaProxy      bool
	Proxy         *ProxyDecision
	mu            sync.Mutex
	preDialedConn net.Conn
}

// TakeConn transfers ownership of the pre-dialed connection, returning nil if already taken.
func (t *TCPTarget) TakeConn() net.Conn {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.preDialedConn
	t.preDialedConn = nil
	return c
}

// Close closes any unconsumed pre-dialed connection.
func (t *TCPTarget) Close() {
	if c := t.TakeConn(); c != nil {
		_ = c.Close()
	}
}

// RunDNSAndTCP resolves target DNS (or proxy DNS) and checks IPv4/IPv6 TCP reachability.
func RunDNSAndTCP(ctx context.Context, t *target.Target, proxy *ProxyDecision, opts Options) (*diag.DNSStage, *diag.TCPStage, *TCPTarget) {
	opts = opts.withDefaults()

	if proxy != nil && proxy.Active {
		return runProxiedDNSAndTCP(ctx, t, proxy, opts)
	}

	dnsStage := runDNS(ctx, t, opts)
	if dnsStage.Status == diag.StatusFail {
		return dnsStage, &diag.TCPStage{Status: diag.StatusSkip}, nil
	}

	tcpStage, tcpTarget := runDirectTCP(ctx, t, dnsStage, opts)
	return dnsStage, tcpStage, tcpTarget
}

func runDNS(ctx context.Context, t *target.Target, opts Options) *diag.DNSStage {
	start := time.Now()
	stage := &diag.DNSStage{
		Status:    diag.StatusOK,
		QueryHost: t.Host,
	}

	if opts.ResolveIP != "" {
		addr, err := netip.ParseAddr(opts.ResolveIP)
		if err != nil {
			stage.Status = diag.StatusFail
			stage.ErrorKind = "dns_invalid_override"
			stage.Error = fmt.Sprintf("invalid --resolve IP %q (pass an IPv4 or IPv6 literal, e.g. --resolve 10.0.1.5): %v", redact.SanitizeTerminal(opts.ResolveIP), err)
			stage.DurationMs = elapsedMs(start)
			return stage
		}
		stage.Skipped = true
		stage.SkipReason = "--resolve override"
		if addr.Is4() {
			stage.IPv4 = []string{addr.String()}
		} else {
			stage.IPv6 = []string{addr.String()}
		}
		stage.Hints = collectIPHints(stage.IPv4, stage.IPv6)
		stage.DurationMs = elapsedMs(start)
		return stage
	}

	if t.IsIP {
		stage.Skipped = true
		stage.SkipReason = "target is already an IP literal"
		if t.IPVersion == 4 {
			stage.IPv4 = []string{t.Host}
		} else {
			stage.IPv6 = []string{t.Host}
		}
		stage.Hints = collectIPHints(stage.IPv4, stage.IPv6)
		stage.DurationMs = elapsedMs(start)
		return stage
	}

	lookupCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var (
		cname string
		v4IPs []net.IP
		v6IPs []net.IP
		v4Err error
		v6Err error
		wg    sync.WaitGroup
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := opts.Resolver.LookupCNAME(lookupCtx, t.Host)
		if err == nil {
			cleanC := strings.TrimSuffix(c, ".")
			if cleanC != "" && !strings.EqualFold(cleanC, strings.TrimSuffix(t.Host, ".")) {
				cname = cleanC
			}
		}
	}()

	if !opts.IPv6Only {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v4IPs, v4Err = opts.Resolver.LookupIP(lookupCtx, "ip4", t.Host)
		}()
	}

	if !opts.IPv4Only {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v6IPs, v6Err = opts.Resolver.LookupIP(lookupCtx, "ip6", t.Host)
		}()
	}

	wg.Wait()

	stage.CNAME = cname
	for _, ip := range v4IPs {
		if ip4 := ip.To4(); ip4 != nil {
			stage.IPv4 = appendUnique(stage.IPv4, ip4.String())
		}
	}
	for _, ip := range v6IPs {
		if ip.To4() == nil && ip.To16() != nil {
			stage.IPv6 = appendUnique(stage.IPv6, ip.String())
		}
	}
	stage.Hints = collectIPHints(stage.IPv4, stage.IPv6)
	stage.DurationMs = elapsedMs(start)

	if len(stage.IPv4) == 0 && len(stage.IPv6) == 0 {
		stage.Status = diag.StatusFail
		firstErr := firstNonNilErr(v4Err, v6Err)
		stage.ErrorKind, stage.Error = classifyDNSError(firstErr)
		if stage.ErrorKind == "dns_nxdomain" && (opts.IPv4Only || opts.IPv6Only) {
			otherNet := "ip4"
			if opts.IPv4Only {
				otherNet = "ip6"
			}
			if cname != "" {
				stage.ErrorKind = "dns_no_records"
			} else if otherIPs, oErr := opts.Resolver.LookupIP(lookupCtx, otherNet, t.Host); oErr == nil && len(otherIPs) > 0 {
				stage.ErrorKind = "dns_no_records"
			}
		}
		return stage
	}

	return stage
}

func runDirectTCP(ctx context.Context, t *target.Target, dnsStage *diag.DNSStage, opts Options) (*diag.TCPStage, *TCPTarget) {
	start := time.Now()
	stage := &diag.TCPStage{Status: diag.StatusOK}

	hasV4 := len(dnsStage.IPv4) > 0 && !opts.IPv6Only
	hasV6 := len(dnsStage.IPv6) > 0 && !opts.IPv4Only

	if !hasV4 && !hasV6 {
		stage.Status = diag.StatusFail
		stage.ErrorKind = "tcp_no_target_ip"
		stage.Error = "no IP addresses available to dial"
		stage.DurationMs = elapsedMs(start)
		return stage, nil
	}

	type probeOutcome struct {
		family string
		probe  *diag.FamilyProbe
		addr   string
		conn   net.Conn
	}

	probeFamily := func(probeCtx context.Context, family, network, ip string) probeOutcome {
		pStart := time.Now()
		addr := net.JoinHostPort(ip, t.Port)
		conn, err := opts.DialContext(probeCtx, network, addr)
		dur := elapsedMs(pStart)
		if err != nil {
			kind, msg := classifyDialError(err)
			return probeOutcome{
				family: family,
				addr:   addr,
				probe: &diag.FamilyProbe{
					IP:         ip,
					Reachable:  false,
					DurationMs: dur,
					ErrorKind:  kind,
					Error:      msg,
				},
			}
		}
		return probeOutcome{
			family: family,
			addr:   addr,
			conn:   conn,
			probe: &diag.FamilyProbe{
				IP:         ip,
				Reachable:  true,
				DurationMs: dur,
			},
		}
	}

	if hasV4 && !hasV6 {
		pCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
		out := probeFamily(pCtx, "ipv4", "tcp4", dnsStage.IPv4[0])
		stage.IPv4 = out.probe
		stage.DurationMs = elapsedMs(start)
		if !out.probe.Reachable {
			stage.Status = diag.StatusFail
			stage.ErrorKind = out.probe.ErrorKind
			stage.Error = out.probe.Error
			return stage, nil
		}
		stage.ConnectedIP = out.probe.IP
		stage.ConnectedFamily = "ipv4"
		return stage, &TCPTarget{ConnectAddr: out.addr, preDialedConn: out.conn}
	}

	if hasV6 && !hasV4 {
		pCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
		out := probeFamily(pCtx, "ipv6", "tcp6", dnsStage.IPv6[0])
		stage.IPv6 = out.probe
		stage.DurationMs = elapsedMs(start)
		if !out.probe.Reachable {
			stage.Status = diag.StatusFail
			stage.ErrorKind = out.probe.ErrorKind
			stage.Error = out.probe.Error
			return stage, nil
		}
		stage.ConnectedIP = out.probe.IP
		stage.ConnectedFamily = "ipv6"
		return stage, &TCPTarget{ConnectAddr: out.addr, preDialedConn: out.conn}
	}

	// Dual-stack Happy-Eyeballs probe: dial IPv4 and IPv6 concurrently.
	// Once one succeeds, cap remaining wait for the other at 1200ms so an IPv6 blackhole is detected quickly.
	v4Ctx, cancelV4 := context.WithTimeout(ctx, opts.Timeout)
	defer cancelV4()
	v6Ctx, cancelV6 := context.WithTimeout(ctx, opts.Timeout)
	defer cancelV6()

	ch := make(chan probeOutcome, 2)
	go func() { ch <- probeFamily(v4Ctx, "ipv4", "tcp4", dnsStage.IPv4[0]) }()
	go func() { ch <- probeFamily(v6Ctx, "ipv6", "tcp6", dnsStage.IPv6[0]) }()

	first := <-ch
	var second probeOutcome

	if first.probe.Reachable {
		grace := happyEyeballsGrace(first.probe.DurationMs, opts.Timeout)
		timer := time.NewTimer(grace)
		select {
		case second = <-ch:
			timer.Stop()
		case <-timer.C:
			if first.family == "ipv4" {
				cancelV6()
			} else {
				cancelV4()
			}
			second = <-ch
		}
	} else {
		second = <-ch
	}

	var v4Out, v6Out probeOutcome
	if first.family == "ipv4" {
		v4Out, v6Out = first, second
	} else {
		v6Out, v4Out = first, second
	}
	stage.IPv4 = v4Out.probe
	stage.IPv6 = v6Out.probe
	stage.DurationMs = elapsedMs(start)

	if stage.IPv6.Reachable && (first.family == "ipv6" || !stage.IPv4.Reachable) {
		if v4Out.conn != nil {
			_ = v4Out.conn.Close()
		}
		stage.ConnectedIP = stage.IPv6.IP
		stage.ConnectedFamily = "ipv6"
		return stage, &TCPTarget{ConnectAddr: net.JoinHostPort(stage.IPv6.IP, t.Port), preDialedConn: v6Out.conn}
	}
	if stage.IPv4.Reachable {
		if v6Out.conn != nil {
			_ = v6Out.conn.Close()
		}
		stage.ConnectedIP = stage.IPv4.IP
		stage.ConnectedFamily = "ipv4"
		if !stage.IPv6.Reachable && shouldFlagIPv6Degradation(stage.IPv4.IP, stage.IPv6) {
			stage.IPv6Fallback = true
			if stage.IPv6.ErrorKind == "tcp_timeout" || stage.IPv6.ErrorKind == "tcp_unreachable" || stage.IPv6.ErrorKind == "tcp_refused" {
				stage.IPv6Blackhole = true
			}
		} else if first.family == "ipv4" && stage.IPv6.Reachable {
			// Both reachable; IPv4 won slightly faster (normal Happy Eyeballs, not a blackhole).
			stage.ConnectedFamily = "ipv4"
		}
		return stage, &TCPTarget{ConnectAddr: net.JoinHostPort(stage.IPv4.IP, t.Port), preDialedConn: v4Out.conn}
	}
	if stage.IPv6.Reachable {
		if v4Out.conn != nil {
			_ = v4Out.conn.Close()
		}
		stage.ConnectedIP = stage.IPv6.IP
		stage.ConnectedFamily = "ipv6"
		return stage, &TCPTarget{ConnectAddr: net.JoinHostPort(stage.IPv6.IP, t.Port), preDialedConn: v6Out.conn}
	}

	if v4Out.conn != nil {
		_ = v4Out.conn.Close()
	}
	if v6Out.conn != nil {
		_ = v6Out.conn.Close()
	}
	stage.Status = diag.StatusFail
	stage.ErrorKind = stage.IPv4.ErrorKind
	stage.Error = stage.IPv4.Error
	return stage, nil
}

func runProxiedDNSAndTCP(ctx context.Context, t *target.Target, proxy *ProxyDecision, opts Options) (*diag.DNSStage, *diag.TCPStage, *TCPTarget) {
	dnsStart := time.Now()
	proxyHost := proxy.ParsedURL.Hostname()
	proxyPort := proxy.ParsedURL.Port()
	if proxyPort == "" {
		switch strings.ToLower(proxy.ParsedURL.Scheme) {
		case "https":
			proxyPort = "443"
		case "socks5", "socks5h":
			proxyPort = "1080"
		default:
			proxyPort = "80"
		}
	}
	proxyAddr := net.JoinHostPort(proxyHost, proxyPort)

	dnsStage := &diag.DNSStage{
		Status:    diag.StatusOK,
		QueryHost: proxyHost,
		ViaProxy:  true,
	}

	if !proxy.IsSupportedScheme() {
		dnsStage.DurationMs = elapsedMs(dnsStart)
		return dnsStage, &diag.TCPStage{
			Status:    diag.StatusFail,
			ErrorKind: "proxy_unsupported_scheme",
			Error:     fmt.Sprintf("unsupported proxy scheme %q", proxy.ParsedURL.Scheme),
		}, nil
	}

	if addr, err := netip.ParseAddr(proxyHost); err == nil {
		dnsStage.Skipped = true
		dnsStage.SkipReason = "proxy host is an IP literal"
		if addr.Is4() {
			dnsStage.IPv4 = []string{addr.String()}
		} else {
			dnsStage.IPv6 = []string{addr.String()}
		}
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
		ips, err := opts.Resolver.LookupIP(lookupCtx, "ip", proxyHost)
		cancel()
		if err != nil || len(ips) == 0 {
			dnsStage.Status = diag.StatusFail
			dnsStage.ErrorKind, dnsStage.Error = classifyDNSError(err)
			dnsStage.DurationMs = elapsedMs(dnsStart)
			return dnsStage, &diag.TCPStage{Status: diag.StatusSkip}, nil
		}
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil {
				dnsStage.IPv4 = appendUnique(dnsStage.IPv4, ip4.String())
			} else {
				dnsStage.IPv6 = appendUnique(dnsStage.IPv6, ip.String())
			}
		}
	}
	dnsStage.Hints = collectIPHints(dnsStage.IPv4, dnsStage.IPv6)
	dnsStage.DurationMs = elapsedMs(dnsStart)

	tcpStart := time.Now()
	tcpStage := &diag.TCPStage{Status: diag.StatusOK}
	dialCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	if proxy.IsSOCKS5() {
		targetAddr := t.HostPort
		if proxy.ParsedURL.Scheme == "socks5" && opts.ResolveIP != "" {
			targetAddr = net.JoinHostPort(opts.ResolveIP, t.Port)
		}
		conn, err := dialSOCKS5(dialCtx, proxyAddr, proxy, targetAddr, opts.DialContext)
		tcpStage.DurationMs = elapsedMs(tcpStart)
		if err != nil {
			tcpStage.Status = diag.StatusFail
			tcpStage.ErrorKind = classifySOCKS5Error(err)
			tcpStage.Error = err.Error()
			return dnsStage, tcpStage, nil
		}
		tcpStage.ConnectedIP = proxyAddr
		tcpStage.ConnectedFamily = proxy.ParsedURL.Scheme
		return dnsStage, tcpStage, &TCPTarget{ConnectAddr: proxyAddr, ViaProxy: true, Proxy: proxy, preDialedConn: conn}
	}

	if t.Scheme == "https" {
		conn, code, status, err := dialTunnel(dialCtx, proxyAddr, proxy, t.HostPort, opts.DialContext)
		tcpStage.DurationMs = elapsedMs(tcpStart)
		tcpStage.ProxyStatusCode = code
		tcpStage.ProxyStatus = status
		if err != nil {
			tcpStage.Status = diag.StatusFail
			if code == http.StatusProxyAuthRequired {
				tcpStage.ErrorKind = "proxy_auth_required"
			} else if code > 0 {
				tcpStage.ErrorKind = "proxy_connect_failed"
			} else {
				tcpStage.ErrorKind, _ = classifyDialError(err)
			}
			tcpStage.Error = err.Error()
			return dnsStage, tcpStage, nil
		}
		tcpStage.ConnectedIP = proxyAddr
		tcpStage.ConnectedFamily = "proxy"
		return dnsStage, tcpStage, &TCPTarget{ConnectAddr: proxyAddr, ViaProxy: true, Proxy: proxy, preDialedConn: conn}
	}

	// Plain HTTP through proxy does not use CONNECT; just verify TCP reachability to proxy.
	conn, err := opts.DialContext(dialCtx, "tcp", proxyAddr)
	tcpStage.DurationMs = elapsedMs(tcpStart)
	if err != nil {
		tcpStage.Status = diag.StatusFail
		tcpStage.ErrorKind, tcpStage.Error = classifyDialError(err)
		return dnsStage, tcpStage, nil
	}
	_ = conn.Close()
	tcpStage.ConnectedIP = proxyAddr
	tcpStage.ConnectedFamily = "proxy"
	return dnsStage, tcpStage, &TCPTarget{ConnectAddr: proxyAddr, ViaProxy: true, Proxy: proxy}
}

type contextDialerAdapter struct {
	fn func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (a contextDialerAdapter) Dial(network, addr string) (net.Conn, error) {
	return a.fn(context.Background(), network, addr)
}

func (a contextDialerAdapter) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return a.fn(ctx, network, addr)
}

func dialSOCKS5(
	ctx context.Context,
	proxyAddr string,
	proxyDec *ProxyDecision,
	targetHostPort string,
	dialFn func(context.Context, string, string) (net.Conn, error),
) (net.Conn, error) {
	var auth *xproxy.Auth
	if proxyDec != nil && proxyDec.ParsedURL != nil && proxyDec.ParsedURL.User != nil {
		password, _ := proxyDec.ParsedURL.User.Password()
		auth = &xproxy.Auth{
			User:     proxyDec.ParsedURL.User.Username(),
			Password: password,
		}
	}

	dialer, err := xproxy.SOCKS5("tcp", proxyAddr, auth, contextDialerAdapter{fn: dialFn})
	if err != nil {
		return nil, err
	}
	if ctxDialer, ok := dialer.(xproxy.ContextDialer); ok {
		return ctxDialer.DialContext(ctx, "tcp", targetHostPort)
	}
	return dialer.Dial("tcp", targetHostPort)
}

func classifySOCKS5Error(err error) string {
	if err == nil {
		return ""
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "authentication") ||
		strings.Contains(lower, "no acceptable") ||
		strings.Contains(lower, "username/password") {
		return "proxy_auth_required"
	}
	if strings.Contains(lower, "socks") ||
		strings.Contains(lower, "not allowed") {
		return "proxy_connect_failed"
	}
	kind, _ := classifyDialError(err)
	return kind
}

func dialTunnel(
	ctx context.Context,
	proxyAddr string,
	proxy *ProxyDecision,
	targetHostPort string,
	dialFn func(context.Context, string, string) (net.Conn, error),
) (net.Conn, int, string, error) {
	if containsHeaderControlChars(targetHostPort) {
		return nil, 0, "", errors.New("invalid proxy CONNECT target host")
	}
	conn, err := dialFn(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, 0, "", err
	}

	if proxy != nil && proxy.ParsedURL != nil && strings.EqualFold(proxy.ParsedURL.Scheme, "https") {
		tlsProxyConn := tls.Client(conn, &tls.Config{
			ServerName: proxy.ParsedURL.Hostname(),
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsProxyConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, 0, "", err
		}
		conn = tlsProxyConn
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\n", targetHostPort)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", targetHostPort)
	reqBuf.WriteString("User-Agent: whyhttps\r\n")
	if proxy != nil && proxy.ParsedURL != nil && proxy.ParsedURL.User != nil {
		creds := proxy.ParsedURL.User.Username()
		if pass, hasPass := proxy.ParsedURL.User.Password(); hasPass {
			creds += ":" + pass
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(creds))
		fmt.Fprintf(&reqBuf, "Proxy-Authorization: Basic %s\r\n", encoded)
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		_ = conn.Close()
		return nil, 0, "", err
	}

	statusCode, statusText, err := readHTTPHeaderStatus(conn)
	if err != nil {
		_ = conn.Close()
		return nil, 0, "", err
	}
	if statusCode != http.StatusOK {
		_ = conn.Close()
		return nil, statusCode, statusText, fmt.Errorf("proxy returned HTTP %d (%s)", statusCode, statusText)
	}
	return conn, statusCode, statusText, nil
}

// readHTTPHeaderStatus reads bytes directly without buffering past \r\n\r\n
// so subsequent TLS handshake bytes on the connection are untouched.
func readHTTPHeaderStatus(conn net.Conn) (int, string, error) {
	var header []byte
	buf := make([]byte, 1)
	const maxHeaderBytes = 16 * 1024

	for len(header) < maxHeaderBytes {
		n, err := conn.Read(buf)
		if n > 0 {
			header = append(header, buf[0])
			if len(header) >= 4 && string(header[len(header)-4:]) == "\r\n\r\n" {
				break
			}
		}
		if err != nil {
			return 0, "", err
		}
	}

	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(string(header))), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return 0, "", err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Status, nil
}

func happyEyeballsGrace(winnerMs float64, timeout time.Duration) time.Duration {
	// RFC 8305 style grace window: give the slower address family enough room for
	// normal routing variance without stalling 1.2s when IPv6 is blackholed.
	grace := time.Duration(winnerMs*4+150) * time.Millisecond
	if grace < 250*time.Millisecond {
		grace = 250 * time.Millisecond
	}
	if grace > 600*time.Millisecond {
		grace = 600 * time.Millisecond
	}
	if timeout > 0 && timeout < grace {
		grace = timeout
	}
	return grace
}

func containsHeaderControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func classifyDNSError(err error) (string, string) {
	if err == nil {
		return "dns_no_records", "no DNS records returned"
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "no data of the requested type") ||
		strings.Contains(lower, "no address associated") ||
		strings.Contains(lower, "nodata") {
		return "dns_no_records", err.Error()
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return "dns_nxdomain", dnsErr.Error()
		}
		if dnsErr.IsTimeout {
			return "dns_timeout", dnsErr.Error()
		}
		if strings.Contains(strings.ToLower(dnsErr.Err), "no such host") {
			return "dns_nxdomain", dnsErr.Error()
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "dns_timeout", err.Error()
	}
	return "dns_error", err.Error()
}

func classifyDialError(err error) (string, string) {
	if err == nil {
		return "", ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "tcp_timeout", err.Error()
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "tcp_timeout", err.Error()
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "i/o timeout") || strings.Contains(lower, "timed out"):
		return "tcp_timeout", err.Error()
	case strings.Contains(lower, "connection refused") || strings.Contains(lower, "actively refused"):
		return "tcp_refused", err.Error()
	case isLocalAddrFamilyUnavailable(lower):
		return "ipv6_unavailable_local", err.Error()
	case strings.Contains(lower, "unreachable"):
		return "tcp_unreachable", err.Error()
	case strings.Contains(lower, "reset by peer") || strings.Contains(lower, "forcibly closed"):
		return "tcp_reset", err.Error()
	default:
		return "tcp_connect_failed", err.Error()
	}
}

func isLocalAddrFamilyUnavailable(lowerErr string) bool {
	return strings.Contains(lowerErr, "network is unreachable") ||
		strings.Contains(lowerErr, "cannot assign requested address") ||
		strings.Contains(lowerErr, "address family not supported") ||
		strings.Contains(lowerErr, "protocol not available")
}

func shouldFlagIPv6Degradation(v4IP string, v6 *diag.FamilyProbe) bool {
	if v6 == nil || v6.ErrorKind == "ipv6_unavailable_local" {
		return false
	}
	// Local dev servers often bind 127.0.0.1 without [::1]; an immediate loopback RST is not a DNS AAAA blackhole.
	if v6.ErrorKind == "tcp_refused" {
		if a4, err := netip.ParseAddr(v4IP); err == nil && a4.IsLoopback() {
			if a6, err := netip.ParseAddr(v6.IP); err == nil && a6.IsLoopback() {
				return false
			}
		}
	}
	return true
}

func collectIPHints(v4, v6 []string) []string {
	var hints []string
	seen := make(map[string]struct{})
	addHint := func(h string) {
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			hints = append(hints, h)
		}
	}

	for _, s := range append(append([]string{}, v4...), v6...) {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		switch {
		case addr.IsLoopback():
			addHint(s + " (loopback)")
		case addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast():
			addHint(s + " (link-local)")
		case addr.IsPrivate():
			addHint(s + " (private RFC1918/ULA)")
		}
	}
	return hints
}

func appendUnique(slice []string, item string) []string {
	for _, existing := range slice {
		if existing == item {
			return slice
		}
	}
	return append(slice, item)
}

func firstNonNilErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

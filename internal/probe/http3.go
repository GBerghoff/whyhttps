package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/redact"
	"github.com/GBerghoff/whyhttps/internal/target"
)

// RunHTTP3 performs an opt-in QUIC TLS 1.3 + HTTP/3 request over UDP.
func RunHTTP3(
	ctx context.Context,
	t *target.Target,
	dnsStage *diag.DNSStage,
	tcpTarget *TCPTarget,
	proxy *ProxyDecision,
	opts Options,
) *diag.HTTP3Stage {
	opts = opts.withDefaults()
	stage := &diag.HTTP3Stage{
		Status:  diag.StatusOK,
		Enabled: true,
	}

	if proxy != nil && proxy.Active {
		stage.Status = diag.StatusSkip
		stage.Skipped = true
		stage.SkipReason = "QUIC/UDP cannot tunnel through HTTP or SOCKS5 proxies"
		return stage
	}

	start := time.Now()

	rootPool, _, poolErr := buildRootPool(opts)
	if poolErr != nil {
		stage.Status = diag.StatusFail
		stage.ErrorKind = "ca_load_failed"
		stage.Error = poolErr.Error()
		stage.DurationMs = elapsedMs(start)
		return stage
	}

	tlsCfg := &tls.Config{
		ServerName: t.SNI,
		RootCAs:    rootPool,
		NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
	}
	if opts.ClientCertFile != "" || opts.ClientKeyFile != "" {
		if opts.ClientCertFile == "" || opts.ClientKeyFile == "" {
			stage.Status = diag.StatusFail
			stage.ErrorKind = "client_cert_load_failed"
			stage.Error = "both --cert and --key are required for client authentication"
			stage.DurationMs = elapsedMs(start)
			return stage
		}
		clientCert, certErr := tls.LoadX509KeyPair(opts.ClientCertFile, opts.ClientKeyFile)
		if certErr != nil {
			stage.Status = diag.StatusFail
			stage.ErrorKind = "client_cert_load_failed"
			stage.Error = fmt.Sprintf("failed to load client cert/key: %v", certErr)
			stage.DurationMs = elapsedMs(start)
			return stage
		}
		tlsCfg.Certificates = []tls.Certificate{clientCert}
	}

	udpNetwork, udpAddrStr, connectedIP := resolveUDPTarget(t, dnsStage, tcpTarget, opts)
	udpAddr, err := net.ResolveUDPAddr(udpNetwork, udpAddrStr)
	if err != nil {
		stage.Status = diag.StatusFail
		stage.ErrorKind = "http3_dial_failed"
		stage.Error = fmt.Sprintf("failed resolving UDP target %s: %v", udpAddrStr, err)
		stage.DurationMs = elapsedMs(start)
		return stage
	}
	if connectedIP != "" {
		stage.ConnectedIP = connectedIP
	} else if udpAddr.IP != nil {
		stage.ConnectedIP = udpAddr.IP.String()
	}

	pc, err := net.ListenPacket(udpNetwork, ":0")
	if err != nil {
		stage.Status = diag.StatusFail
		stage.ErrorKind = "http3_dial_failed"
		stage.Error = fmt.Sprintf("failed opening local UDP socket: %v", err)
		stage.DurationMs = elapsedMs(start)
		return stage
	}

	quicTr := &quic.Transport{Conn: pc}
	defer func() {
		_ = quicTr.Close()
		_ = pc.Close()
	}()

	var (
		mu             sync.Mutex
		quicMs         float64
		quicVerified   bool
		negotiatedALPN string
		tlsVer         string
	)

	h3Tr := &http3.Transport{
		TLSClientConfig: tlsCfg,
		QUICConfig: &quic.Config{
			HandshakeIdleTimeout: opts.Timeout,
			MaxIdleTimeout:       opts.Timeout,
		},
		Dial: func(dialCtx context.Context, _ string, dialTLSCfg *tls.Config, dialQUICCfg *quic.Config) (*quic.Conn, error) {
			qStart := time.Now()
			qConn, qErr := quicTr.Dial(dialCtx, udpAddr, dialTLSCfg, dialQUICCfg)
			dMs := elapsedMs(qStart)
			if qErr != nil {
				mu.Lock()
				quicMs = dMs
				mu.Unlock()
				return nil, qErr
			}
			cs := qConn.ConnectionState().TLS
			mu.Lock()
			quicMs = dMs
			quicVerified = true
			negotiatedALPN = cs.NegotiatedProtocol
			tlsVer = tlsVersionName(cs.Version)
			mu.Unlock()
			return qConn, nil
		},
	}
	defer func() { _ = h3Tr.Close() }()

	client := &http.Client{
		Transport: h3Tr,
		Timeout:   opts.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()

	reqCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	method := strings.ToUpper(opts.Method)
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(reqCtx, method, t.RawURL.String(), nil)
	if err != nil {
		stage.Status = diag.StatusFail
		stage.ErrorKind = "http3_request_error"
		stage.Error = err.Error()
		stage.DurationMs = elapsedMs(start)
		return stage
	}
	req.Header.Set("User-Agent", "whyhttps/0.1")
	reqHeaders, _ := parseRequestHeaders(opts.Headers)
	applyRequestHeaders(req, reqHeaders, false)

	resp, err := client.Do(req)

	mu.Lock()
	stage.QUICMs = quicMs
	stage.Verified = quicVerified
	stage.ALPN = negotiatedALPN
	stage.TLSVersion = tlsVer
	mu.Unlock()

	if err != nil {
		stage.Status = diag.StatusFail
		kind, udpBlocked := classifyHTTP3Error(err)
		stage.ErrorKind = kind
		stage.UDPBlocked = udpBlocked
		stage.Error = err.Error()
		stage.DurationMs = elapsedMs(start)
		return stage
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = readResponseBody(resp, maxInspectBodyBytes, maxChunkedDrainBytes)

	stage.StatusCode = resp.StatusCode
	stage.HTTPStatus = redact.SanitizeTerminal(resp.Status)
	stage.Protocol = redact.SanitizeTerminal(resp.Proto)
	if stage.Protocol == "" {
		stage.Protocol = "HTTP/3.0"
	}
	if stage.ALPN == "" {
		stage.ALPN = http3.NextProtoH3
	}
	if resp.StatusCode >= 400 {
		stage.Status = diag.StatusFail
		stage.ErrorKind = "http3_status_error"
		stage.Error = fmt.Sprintf("HTTP/3 returned %d (%s)", resp.StatusCode, resp.Status)
	}
	stage.DurationMs = elapsedMs(start)
	return stage
}

func resolveUDPTarget(t *target.Target, dnsStage *diag.DNSStage, tcpTarget *TCPTarget, opts Options) (network, targetAddr, ipStr string) {
	if tcpTarget != nil && !tcpTarget.ViaProxy && tcpTarget.ConnectAddr != "" {
		if host, _, err := net.SplitHostPort(tcpTarget.ConnectAddr); err == nil {
			if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
				if addr.Is4() {
					return "udp4", tcpTarget.ConnectAddr, host
				}
				return "udp6", tcpTarget.ConnectAddr, host
			}
		}
		return "udp", tcpTarget.ConnectAddr, ""
	}
	if dnsStage != nil {
		if len(dnsStage.IPv4) > 0 && !opts.IPv6Only {
			ip := dnsStage.IPv4[0]
			return "udp4", net.JoinHostPort(ip, t.Port), ip
		}
		if len(dnsStage.IPv6) > 0 && !opts.IPv4Only {
			ip := dnsStage.IPv6[0]
			return "udp6", net.JoinHostPort(ip, t.Port), ip
		}
	}
	if opts.IPv4Only {
		return "udp4", t.HostPort, ""
	}
	if opts.IPv6Only {
		return "udp6", t.HostPort, ""
	}
	return "udp", t.HostPort, ""
}

func classifyHTTP3Error(err error) (kind string, udpBlocked bool) {
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "no application protocol"):
		return "http3_alpn_unsupported", false
	case strings.Contains(lower, "x509:") ||
		strings.Contains(lower, "unknown authority") ||
		strings.Contains(lower, "bad certificate") ||
		strings.Contains(lower, "certificate required") ||
		strings.Contains(lower, "remote error: tls:"):
		return "http3_tls_error", false
	case strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "deadline exceeded") ||
		strings.Contains(lower, "no recent network activity") ||
		strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "unreachable") ||
		strings.Contains(lower, "reset") ||
		strings.Contains(lower, "forcibly closed"):
		return "http3_udp_blocked", true
	default:
		return "http3_dial_failed", false
	}
}

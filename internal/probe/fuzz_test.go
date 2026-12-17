package probe

import (
	"bufio"
	"bytes"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

type readOnlyMemConn struct {
	*bytes.Reader
}

func (readOnlyMemConn) Write(p []byte) (int, error)        { return len(p), nil }
func (readOnlyMemConn) Close() error                       { return nil }
func (readOnlyMemConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (readOnlyMemConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (readOnlyMemConn) SetDeadline(_ time.Time) error      { return nil }
func (readOnlyMemConn) SetReadDeadline(_ time.Time) error  { return nil }
func (readOnlyMemConn) SetWriteDeadline(_ time.Time) error { return nil }

func FuzzResolveProxyAndNoProxy(f *testing.F) {
	seeds := [][3]string{
		{"https://api.example.com:8443/v1", "http://user:pass@proxy.corp:8080", ".example.com,10.0.0.0/8,localhost:8443"},
		{"http://[fe80::1]:8080/test", "socks5h://127.0.0.1:1080", "[fe80::1]:8080,*"},
		{"https://10.1.2.3/health", "proxy.local:3128", "10.0.0.0/8"},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1], s[2])
	}

	f.Fuzz(func(_ *testing.T, rawTarget, rawProxy, noProxy string) {
		u, _ := url.Parse(rawTarget)
		lookup := func(k string) string {
			switch strings.ToUpper(k) {
			case "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY":
				return rawProxy
			case "NO_PROXY":
				return noProxy
			default:
				return ""
			}
		}
		_ = ResolveProxy(u, lookup, false, "")
		_ = ResolveProxy(u, lookup, false, rawProxy)
	})
}

func FuzzWireProtocolParsers(f *testing.F) {
	seeds := [][]byte{
		[]byte("HTTP/1.1 200 Connection established\r\nProxy-Agent: test\r\n\r\nextra"),
		[]byte("HTTP/1.1 407 Proxy Auth Required\r\n\r\n"),
		[]byte("220 mail.example ESMTP\r\n250-mail.example\r\n250 STARTTLS\r\n220 Go ahead\r\n"),
		[]byte("* OK IMAP4rev1 Ready\r\n* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK Begin TLS\r\n"),
		[]byte("S"),
		[]byte("N"),
		[]byte("\x00\xff\r\nmalformed\r\n\r\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _, _ = readHTTPHeaderStatus(readOnlyMemConn{Reader: bytes.NewReader(data)})
		_, _, _ = readSMTPReply(bufio.NewReader(bytes.NewReader(data)))
		_, _, _, _ = negotiateSMTPStartTLS(readOnlyMemConn{Reader: bytes.NewReader(data)})
		_, _, _, _ = negotiateIMAPStartTLS(readOnlyMemConn{Reader: bytes.NewReader(data)})
		_, _, _, _ = negotiatePostgresStartTLS(readOnlyMemConn{Reader: bytes.NewReader(data)})
	})
}

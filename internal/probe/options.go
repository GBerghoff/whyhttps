// Package probe executes the staged network, TLS, HTTP, and CORS checks.
package probe

import (
	"context"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Resolver wraps DNS lookups so tests can run offline.
type Resolver interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// Options configures a diagnostic run. Zero values use safe defaults.
type Options struct {
	Timeout           time.Duration
	Method            string
	Headers           []string
	Origin            string
	CORSMethod        string
	CORSHeaders       []string
	CORSCredentials   bool
	MaxRedirects      int
	NoRedirects       bool
	CACertFile        string
	ClientCertFile    string
	ClientKeyFile     string
	SNI               string
	ResolveIP         string
	WarnDays          int
	DisableExpiryWarn bool
	IPv4Only          bool
	IPv6Only          bool
	ProxyURL          string
	NoProxy           bool
	CheckOCSP         bool
	CheckHTTP3        bool
	StartTLS          string

	// Injectable dependencies for offline testing.
	LookupEnv     func(string) string
	HostsFilePath string
	Resolver      Resolver
	DialContext   func(ctx context.Context, network, addr string) (net.Conn, error)
	RootCAs       *x509.CertPool
	Now           func() time.Time
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Method == "" {
		o.Method = "GET"
	}
	if !o.NoRedirects && o.MaxRedirects <= 0 {
		o.MaxRedirects = 10
	}
	if o.NoRedirects {
		o.MaxRedirects = 0
	}
	if o.WarnDays <= 0 {
		o.WarnDays = 30
	}
	if o.LookupEnv == nil {
		o.LookupEnv = os.Getenv
	}
	if o.HostsFilePath == "" {
		o.HostsFilePath = defaultHostsPath(o.LookupEnv)
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.DialContext == nil {
		d := &net.Dialer{}
		o.DialContext = d.DialContext
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

func defaultHostsPath(lookupEnv func(string) string) string {
	if runtime.GOOS == "windows" {
		root := lookupEnv("SystemRoot")
		if root == "" {
			root = lookupEnv("WINDIR")
		}
		if root == "" {
			root = `C:\Windows`
		}
		return filepath.Join(root, "System32", "drivers", "etc", "hosts")
	}
	return "/etc/hosts"
}

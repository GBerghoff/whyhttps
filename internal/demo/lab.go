// Package demo provides an ephemeral, offline loopback lab covering common HTTPS failures.
package demo

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/probe"
)

// Scenario describes one live loopback diagnostic endpoint inside a Lab.
type Scenario struct {
	Name        string
	Description string
	URL         string
	ExtraArgs   []string
	Options     probe.Options
}

// ShowcaseResult holds the executed diagnostic report for a scenario.
type ShowcaseResult struct {
	Scenario Scenario
	Report   *diag.Report
}

// DemoShowcase aggregates all scenario runs and a comparison between healthy and missing-intermediate.
type DemoShowcase struct {
	Results []*ShowcaseResult
	Compare *diag.CompareReport
}

// Lab runs self-contained loopback HTTPS, AIA, and OCSP servers backed by ephemeral ECDSA PKI.
type Lab struct {
	RootCert         *x509.Certificate
	RootKey          *ecdsa.PrivateKey
	RootPEM          []byte
	IntermediateCert *x509.Certificate
	IntermediateKey  *ecdsa.PrivateKey
	IntermediatePEM  []byte
	RootPool         *x509.CertPool
	ClientCertPEM    []byte
	ClientKeyPEM     []byte

	AIAURL    string
	OCSPURL   string
	hostsFile string
	tempDirs  []string
	servers   []*http.Server
	scenarios []Scenario
}

// NewLab generates ephemeral PKI and starts all demo loopback servers on 127.0.0.1:0.
func NewLab() (*Lab, error) {
	lab := &Lab{}
	ok := false
	defer func() {
		if !ok {
			_ = lab.Close()
		}
	}()

	if err := lab.initPKI(); err != nil {
		return nil, err
	}

	hostsDir, err := os.MkdirTemp("", "whyhttps-demo-hosts-*")
	if err != nil {
		return nil, err
	}
	lab.tempDirs = append(lab.tempDirs, hostsDir)
	lab.hostsFile = filepath.Join(hostsDir, "hosts")
	if err := os.WriteFile(lab.hostsFile, []byte("127.0.0.1 localhost\n"), 0o600); err != nil {
		return nil, err
	}

	if err := lab.startHelperServers(); err != nil {
		return nil, err
	}
	if err := lab.startScenarios(); err != nil {
		return nil, err
	}

	ok = true
	return lab, nil
}

// Scenarios returns the ordered list of active demo scenarios.
func (l *Lab) Scenarios() []Scenario {
	out := make([]Scenario, len(l.scenarios))
	copy(out, l.scenarios)
	return out
}

// ScenarioNames returns the names of all scenarios in order.
func (l *Lab) ScenarioNames() []string {
	names := make([]string, 0, len(l.scenarios))
	for _, s := range l.scenarios {
		names = append(names, s.Name)
	}
	return names
}

// FindScenario looks up a scenario by name.
func (l *Lab) FindScenario(name string) (Scenario, bool) {
	for _, s := range l.scenarios {
		if s.Name == name {
			return s, true
		}
	}
	return Scenario{}, false
}

// BaseOptions returns isolated offline probe options trusting the lab's ephemeral Root CA.
func (l *Lab) BaseOptions() probe.Options {
	return probe.Options{
		Timeout:       3 * time.Second,
		WarnDays:      30,
		LookupEnv:     func(string) string { return "" },
		HostsFilePath: l.hostsFile,
		RootCAs:       l.RootPool,
		NoProxy:       true,
	}
}

// RunScenario executes the probe for a named scenario.
func (l *Lab) RunScenario(ctx context.Context, name string) (*diag.Report, error) {
	sc, ok := l.FindScenario(name)
	if !ok {
		return nil, fmt.Errorf("unknown demo scenario %q (valid: %v)", name, l.ScenarioNames())
	}
	return probe.Run(ctx, sc.URL, sc.Options), nil
}

// RunAll executes every demo scenario plus a comparison between healthy and missing-intermediate.
func (l *Lab) RunAll(ctx context.Context) (*DemoShowcase, error) {
	results := make([]*ShowcaseResult, 0, len(l.scenarios))
	var healthyRep, missingRep *diag.Report

	for _, sc := range l.scenarios {
		rep := probe.Run(ctx, sc.URL, sc.Options)
		results = append(results, &ShowcaseResult{Scenario: sc, Report: rep})
		if sc.Name == "healthy" {
			healthyRep = rep
		}
		if sc.Name == "missing-intermediate" {
			missingRep = rep
		}
	}

	var cmp *diag.CompareReport
	if healthyRep != nil && missingRep != nil {
		cmp = diag.Compare(healthyRep, missingRep)
	}

	return &DemoShowcase{
		Results: results,
		Compare: cmp,
	}, nil
}

// WriteTempCerts writes ca.pem, client.pem, and client.key to a temporary directory cleaned up by Close.
func (l *Lab) WriteTempCerts() (dir, caPath, clientCertPath, clientKeyPath string, err error) {
	dir, err = os.MkdirTemp("", "whyhttps-demo-certs-*")
	if err != nil {
		return "", "", "", "", err
	}
	l.tempDirs = append(l.tempDirs, dir)

	caPath = filepath.Join(dir, "ca.pem")
	clientCertPath = filepath.Join(dir, "client.pem")
	clientKeyPath = filepath.Join(dir, "client.key")

	if err := os.WriteFile(caPath, l.RootPEM, 0o600); err != nil {
		return "", "", "", "", err
	}
	if err := os.WriteFile(clientCertPath, l.ClientCertPEM, 0o600); err != nil {
		return "", "", "", "", err
	}
	if err := os.WriteFile(clientKeyPath, l.ClientKeyPEM, 0o600); err != nil {
		return "", "", "", "", err
	}
	return dir, caPath, clientCertPath, clientKeyPath, nil
}

// Close stops all loopback servers and removes any temporary certificate directories.
func (l *Lab) Close() error {
	var firstErr error
	for _, srv := range l.servers {
		if err := srv.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, dir := range l.tempDirs {
		_ = os.RemoveAll(dir)
	}
	l.servers = nil
	l.tempDirs = nil
	return firstErr
}

func (l *Lab) initPKI() error {
	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "whyhttps Demo Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            2,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return err
	}

	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "whyhttps Demo Intermediate CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(180 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, &intKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	intCert, err := x509.ParseCertificate(intDER)
	if err != nil {
		return err
	}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	clientTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "demo-client"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, rootCert, &clientKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	clientKeyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		return err
	}

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	l.RootCert = rootCert
	l.RootKey = rootKey
	l.RootPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	l.IntermediateCert = intCert
	l.IntermediateKey = intKey
	l.IntermediatePEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intDER})
	l.RootPool = pool
	l.ClientCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
	l.ClientKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: clientKeyDER})
	return nil
}

type demoLeafConfig struct {
	serial      int64
	cn          string
	dnsNames    []string
	ips         []net.IP
	notBefore   time.Time
	notAfter    time.Time
	aiaURLs     []string
	ocspServers []string
}

func (l *Lab) issueLeaf(cfg demoLeafConfig) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	now := time.Now().UTC()
	if cfg.notBefore.IsZero() {
		cfg.notBefore = now.Add(-1 * time.Hour)
	}
	if cfg.notAfter.IsZero() {
		cfg.notAfter = now.Add(90 * 24 * time.Hour)
	}
	if cfg.cn == "" {
		cfg.cn = "127.0.0.1"
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(cfg.serial),
		Subject:               pkix.Name{CommonName: cfg.cn},
		NotBefore:             cfg.notBefore,
		NotAfter:              cfg.notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              cfg.dnsNames,
		IPAddresses:           cfg.ips,
		IssuingCertificateURL: cfg.aiaURLs,
		OCSPServer:            cfg.ocspServers,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, l.IntermediateCert, &key.PublicKey, l.IntermediateKey)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func (l *Lab) startHelperServers() error {
	// 1) AIA intermediate server
	aiaPort, err := l.listenHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/intermediate.crt" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(l.IntermediateCert.Raw)
	}))
	if err != nil {
		return err
	}
	l.AIAURL = "http://127.0.0.1:" + aiaPort + "/intermediate.crt"

	// 2) OCSP responder (serial 108 is revoked)
	const revokedSerial = int64(108)
	ocspPort, err := l.listenHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		req, err := ocsp.ParseRequest(body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()
		tmpl := ocsp.Response{
			SerialNumber: req.SerialNumber,
			Status:       ocsp.Good,
			ThisUpdate:   now.Add(-time.Minute),
			NextUpdate:   now.Add(24 * time.Hour),
		}
		if req.SerialNumber.Int64() == revokedSerial {
			tmpl.Status = ocsp.Revoked
			tmpl.RevokedAt = now.Add(-4 * time.Hour)
			tmpl.RevocationReason = ocsp.KeyCompromise
		}
		der, err := ocsp.CreateResponse(l.IntermediateCert, l.IntermediateCert, tmpl, l.IntermediateKey)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(der)
	}))
	if err != nil {
		return err
	}
	l.OCSPURL = "http://127.0.0.1:" + ocspPort + "/ocsp"
	return nil
}

func (l *Lab) startScenarios() error {
	base := l.BaseOptions()
	localIPs := []net.IP{net.ParseIP("127.0.0.1")}
	localDNS := []string{"localhost"}

	// 1. healthy (TLS 1.3 + h2 + valid CORS)
	healthyLeaf, healthyKey, err := l.issueLeaf(demoLeafConfig{
		serial:   101,
		cn:       "127.0.0.1",
		dnsNames: localDNS,
		ips:      localIPs,
	})
	if err != nil {
		return err
	}
	healthyPort, err := l.listenTLS(&tls.Config{
		Certificates: []tls.Certificate{makeTLSCert(healthyLeaf, healthyKey, l.IntermediateCert)},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://app.demo.local")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Vary", "Origin")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "healthy\n")
	}))
	if err != nil {
		return err
	}
	healthyOpts := base
	healthyOpts.Origin = "https://app.demo.local"
	healthyOpts.CORSMethod = "POST"
	healthyOpts.CORSCredentials = true

	// 2. missing-intermediate (leaf only with working AIA URL)
	aiaLeaf, aiaKey, err := l.issueLeaf(demoLeafConfig{
		serial:   102,
		cn:       "127.0.0.1",
		dnsNames: localDNS,
		ips:      localIPs,
		aiaURLs:  []string{l.AIAURL},
	})
	if err != nil {
		return err
	}
	aiaPort, err := l.listenTLS(&tls.Config{
		Certificates: []tls.Certificate{makeTLSCert(aiaLeaf, aiaKey)},
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "missing-intermediate\n")
	}))
	if err != nil {
		return err
	}

	// 3. expired
	now := time.Now().UTC()
	expLeaf, expKey, err := l.issueLeaf(demoLeafConfig{
		serial:    103,
		cn:        "127.0.0.1",
		dnsNames:  localDNS,
		ips:       localIPs,
		notBefore: now.Add(-60 * 24 * time.Hour),
		notAfter:  now.Add(-14 * 24 * time.Hour),
	})
	if err != nil {
		return err
	}
	expPort, err := l.listenTLS(&tls.Config{
		Certificates: []tls.Certificate{makeTLSCert(expLeaf, expKey, l.IntermediateCert)},
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	if err != nil {
		return err
	}

	// 4. wrong-san
	sanLeaf, sanKey, err := l.issueLeaf(demoLeafConfig{
		serial:   104,
		cn:       "api.internal.example",
		dnsNames: []string{"api.internal.example"},
	})
	if err != nil {
		return err
	}
	sanPort, err := l.listenTLS(&tls.Config{
		Certificates: []tls.Certificate{makeTLSCert(sanLeaf, sanKey, l.IntermediateCert)},
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	if err != nil {
		return err
	}

	// 5. mtls
	mtlsLeaf, mtlsKey, err := l.issueLeaf(demoLeafConfig{
		serial:   105,
		cn:       "127.0.0.1",
		dnsNames: localDNS,
		ips:      localIPs,
	})
	if err != nil {
		return err
	}
	mtlsPort, err := l.listenTLS(&tls.Config{
		Certificates: []tls.Certificate{makeTLSCert(mtlsLeaf, mtlsKey, l.IntermediateCert)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    l.RootPool,
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "mtls-ok\n")
	}))
	if err != nil {
		return err
	}

	// 6. redirect-loop
	loopLeaf, loopKey, err := l.issueLeaf(demoLeafConfig{
		serial:   106,
		cn:       "127.0.0.1",
		dnsNames: localDNS,
		ips:      localIPs,
	})
	if err != nil {
		return err
	}
	loopPort, err := l.listenTLS(&tls.Config{
		Certificates: []tls.Certificate{makeTLSCert(loopLeaf, loopKey, l.IntermediateCert)},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/a", http.StatusFound)
	}))
	if err != nil {
		return err
	}

	// 7. bad-cors
	corsLeaf, corsKey, err := l.issueLeaf(demoLeafConfig{
		serial:   107,
		cn:       "127.0.0.1",
		dnsNames: localDNS,
		ips:      localIPs,
	})
	if err != nil {
		return err
	}
	corsPort, err := l.listenTLS(&tls.Config{
		Certificates: []tls.Certificate{makeTLSCert(corsLeaf, corsKey, l.IntermediateCert)},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	if err != nil {
		return err
	}
	corsOpts := base
	corsOpts.Origin = "https://app.demo.local"
	corsOpts.CORSMethod = "POST"
	corsOpts.CORSCredentials = true

	// 8. ocsp-revoked
	revokedLeaf, revokedKey, err := l.issueLeaf(demoLeafConfig{
		serial:      108,
		cn:          "127.0.0.1",
		dnsNames:    localDNS,
		ips:         localIPs,
		ocspServers: []string{l.OCSPURL},
	})
	if err != nil {
		return err
	}
	revokedPort, err := l.listenTLS(&tls.Config{
		Certificates: []tls.Certificate{makeTLSCert(revokedLeaf, revokedKey, l.IntermediateCert)},
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	if err != nil {
		return err
	}
	ocspOpts := base
	ocspOpts.CheckOCSP = true

	// 9. corp-mitm (simulated untrusted Zscaler inspection proxy)
	zscalerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	zscalerTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(901),
		Subject:               pkix.Name{CommonName: "Zscaler Intermediate Root CA", Organization: []string{"Zscaler Inc."}},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(180 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	zscalerDER, err := x509.CreateCertificate(rand.Reader, zscalerTmpl, zscalerTmpl, &zscalerKey.PublicKey, zscalerKey)
	if err != nil {
		return err
	}
	zscalerCA, err := x509.ParseCertificate(zscalerDER)
	if err != nil {
		return err
	}
	mitmLeafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	mitmLeafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(109),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              localDNS,
		IPAddresses:           localIPs,
	}
	mitmLeafDER, err := x509.CreateCertificate(rand.Reader, mitmLeafTmpl, zscalerCA, &mitmLeafKey.PublicKey, zscalerKey)
	if err != nil {
		return err
	}
	mitmLeaf, err := x509.ParseCertificate(mitmLeafDER)
	if err != nil {
		return err
	}
	mitmPort, err := l.listenTLS(&tls.Config{
		Certificates: []tls.Certificate{makeTLSCert(mitmLeaf, mitmLeafKey, zscalerCA)},
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	if err != nil {
		return err
	}

	l.scenarios = []Scenario{
		{
			Name:        "healthy",
			Description: "TLS 1.3 + HTTP/2 + full certificate chain + valid CORS preflight",
			URL:         "https://127.0.0.1:" + healthyPort,
			ExtraArgs:   []string{"--origin", "https://app.demo.local", "--cors-method", "POST", "--cors-credentials"},
			Options:     healthyOpts,
		},
		{
			Name:        "missing-intermediate",
			Description: "Server omits intermediate CA (leaf carries working AIA URL)",
			URL:         "https://127.0.0.1:" + aiaPort,
			Options:     base,
		},
		{
			Name:        "expired",
			Description: "Leaf certificate expired 14 days ago",
			URL:         "https://127.0.0.1:" + expPort,
			Options:     base,
		},
		{
			Name:        "wrong-san",
			Description: "SAN mismatch (certificate issued for api.internal.example)",
			URL:         "https://127.0.0.1:" + sanPort,
			Options:     base,
		},
		{
			Name:        "mtls",
			Description: "Mutual TLS required (RequireAndVerifyClientCert)",
			URL:         "https://127.0.0.1:" + mtlsPort,
			Options:     base,
		},
		{
			Name:        "redirect-loop",
			Description: "HTTPS 302 redirect loop (/a <-> /b)",
			URL:         "https://127.0.0.1:" + loopPort + "/a",
			Options:     base,
		},
		{
			Name:        "bad-cors",
			Description: "CORS preflight wildcard '*' combined with Allow-Credentials: true",
			URL:         "https://127.0.0.1:" + corsPort,
			ExtraArgs:   []string{"--origin", "https://app.demo.local", "--cors-method", "POST", "--cors-credentials"},
			Options:     corsOpts,
		},
		{
			Name:        "ocsp-revoked",
			Description: "Certificate revoked via loopback OCSP responder (--ocsp)",
			URL:         "https://127.0.0.1:" + revokedPort,
			ExtraArgs:   []string{"--ocsp"},
			Options:     ocspOpts,
		},
		{
			Name:        "corp-mitm",
			Description: "Intercepted by untrusted corporate TLS proxy CA (Zscaler)",
			URL:         "https://127.0.0.1:" + mitmPort,
			Options:     base,
		},
	}
	return nil
}

func (l *Lab) listenHTTP(handler http.Handler) (string, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	l.servers = append(l.servers, srv)
	go func() { _ = srv.Serve(ln) }()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port, nil
}

func (l *Lab) listenTLS(cfg *tls.Config, handler http.Handler) (string, error) {
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	tlsLn := tls.NewListener(rawLn, cfg)
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	l.servers = append(l.servers, srv)
	go func() { _ = srv.Serve(tlsLn) }()
	_, port, _ := net.SplitHostPort(rawLn.Addr().String())
	return port, nil
}

func makeTLSCert(cert *x509.Certificate, key *ecdsa.PrivateKey, extras ...*x509.Certificate) tls.Certificate {
	chain := make([][]byte, 0, 1+len(extras))
	chain = append(chain, cert.Raw)
	for _, ex := range extras {
		chain = append(chain, ex.Raw)
	}
	return tls.Certificate{
		Certificate: chain,
		PrivateKey:  key,
		Leaf:        cert,
	}
}

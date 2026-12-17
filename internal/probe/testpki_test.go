package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testPKI struct {
	RootCert         *x509.Certificate
	RootKey          *ecdsa.PrivateKey
	RootPEM          []byte
	IntermediateCert *x509.Certificate
	IntermediateKey  *ecdsa.PrivateKey
	IntermediatePEM  []byte
	RootPool         *x509.CertPool
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()

	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "WhyHTTPS Test Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            2,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("intermediate key: %v", err)
	}
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "WhyHTTPS Test Intermediate CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(180 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, &intKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("intermediate cert: %v", err)
	}
	intCert, err := x509.ParseCertificate(intDER)
	if err != nil {
		t.Fatalf("parse intermediate: %v", err)
	}
	intPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intDER})

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	return &testPKI{
		RootCert:         rootCert,
		RootKey:          rootKey,
		RootPEM:          rootPEM,
		IntermediateCert: intCert,
		IntermediateKey:  intKey,
		IntermediatePEM:  intPEM,
		RootPool:         pool,
	}
}

type leafSpec struct {
	cn            string
	dnsNames      []string
	ips           []net.IP
	notBefore     time.Time
	notAfter      time.Time
	aiaURLs       []string
	ocspServers   []string
	crlDistPoints []string
	selfSigned    bool
	signByRoot    bool
	extUsage      []x509.ExtKeyUsage
}

func (p *testPKI) issueLeaf(t *testing.T, spec leafSpec) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()

	now := time.Now().UTC()
	nb := spec.notBefore
	if nb.IsZero() {
		nb = now.Add(-1 * time.Hour)
	}
	na := spec.notAfter
	if na.IsZero() {
		na = now.Add(90 * 24 * time.Hour)
	}
	cn := spec.cn
	if cn == "" {
		cn = "test.local"
	}
	ext := spec.extUsage
	if len(ext) == 0 {
		ext = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           ext,
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              spec.dnsNames,
		IPAddresses:           spec.ips,
		IssuingCertificateURL: spec.aiaURLs,
		OCSPServer:            spec.ocspServers,
		CRLDistributionPoints: spec.crlDistPoints,
	}

	signerCert := p.IntermediateCert
	signerKey := p.IntermediateKey
	if spec.selfSigned {
		signerCert = tmpl
		signerKey = key
	} else if spec.signByRoot {
		signerCert = p.RootCert
		signerKey = p.RootKey
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return cert, key, certPEM, keyPEM
}

func (p *testPKI) tlsCert(t *testing.T, cert *x509.Certificate, key *ecdsa.PrivateKey, extras ...*x509.Certificate) tls.Certificate {
	t.Helper()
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

func writeTempPEM(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

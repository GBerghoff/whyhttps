package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

func issueCustomCACertChain(t *testing.T, caSubject pkix.Name) (*x509.Certificate, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(700),
		Subject:               caSubject,
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(701),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	leafCert, _ := x509.ParseCertificate(leafDER)
	return caCert, leafCert, leafKey
}

func TestLoopbackCorporateMITMAndAltSvc(t *testing.T) {
	pki := newTestPKI(t)
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})

	t.Run("zscaler untrusted triggers exit 5 corporate_mitm_untrusted", func(t *testing.T) {
		caCert, leaf, key := issueCustomCACertChain(t, pkix.Name{
			CommonName:   "Zscaler Intermediate Root CA",
			Organization: []string{"Zscaler Inc."},
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, caCert)},
		}, okHandler)
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "corporate_mitm_untrusted" {
			t.Fatalf("got exit=%d code=%q (%s), want 5/corporate_mitm_untrusted", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if rep.Stages.TLS.CorporateMITM == nil || rep.Stages.TLS.CorporateMITM.Vendor != "Zscaler" || rep.Stages.TLS.CorporateMITM.Trusted {
			t.Fatalf("unexpected CorporateMITM: %+v", rep.Stages.TLS.CorporateMITM)
		}
		if !strings.Contains(rep.Remediation, "NODE_EXTRA_CA_CERTS") {
			t.Fatalf("expected runtime CA env hints in remediation: %q", rep.Remediation)
		}
	})

	t.Run("zscaler trusted triggers exit 1 corporate_mitm_detected warning", func(t *testing.T) {
		caCert, leaf, key := issueCustomCACertChain(t, pkix.Name{
			CommonName:   "Zscaler Intermediate Root CA",
			Organization: []string{"Zscaler Inc."},
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, caCert)},
		}, okHandler)
		defer stop()

		opts := baseTestOpts(t, pki)
		pool := x509.NewCertPool()
		pool.AddCert(caCert)
		opts.RootCAs = pool

		rep := Run(context.Background(), "https://127.0.0.1:"+port, opts)
		if rep.ExitCode != diag.ExitWarn || rep.RootCauseCode != "corporate_mitm_detected" {
			t.Fatalf("got exit=%d code=%q (%s), want 1/corporate_mitm_detected", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if rep.Stages.TLS.CorporateMITM == nil || !rep.Stages.TLS.CorporateMITM.Trusted {
			t.Fatalf("expected Trusted=true CorporateMITM: %+v", rep.Stages.TLS.CorporateMITM)
		}
	})

	t.Run("netskope and cloudflare gateway match while regular cloudflare CDN does not", func(t *testing.T) {
		cases := []struct {
			subject    pkix.Name
			wantMITM   bool
			wantVendor string
		}{
			{pkix.Name{CommonName: "Netskope Inspection CA", Organization: []string{"Netskope Inc."}}, true, "Netskope"},
			{pkix.Name{CommonName: "Cloudflare Gateway CA", Organization: []string{"Cloudflare, Inc."}}, true, "Cloudflare Zero Trust"},
			{pkix.Name{CommonName: "Cloudflare Inc ECC CA-3", Organization: []string{"Cloudflare, Inc."}}, false, ""},
		}
		for _, tc := range cases {
			caCert, leaf, _ := issueCustomCACertChain(t, tc.subject)
			got, vendor, _ := DetectCorporateMITM([]*x509.Certificate{leaf, caCert})
			if got != tc.wantMITM || vendor != tc.wantVendor {
				t.Errorf("%s: got (%v, %q), want (%v, %q)", tc.subject.CommonName, got, vendor, tc.wantMITM, tc.wantVendor)
			}
		}
	})

	t.Run("Alt-Svc h3 hint sets HTTP3Advertised while keeping exit 0", func(t *testing.T) {
		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:  "127.0.0.1",
			ips: []net.IP{net.ParseIP("127.0.0.1")},
		})
		port, stop := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		}, okHandler)
		defer stop()

		rep := Run(context.Background(), "https://127.0.0.1:"+port, baseTestOpts(t, pki))
		if rep.ExitCode != diag.ExitOK {
			t.Fatalf("got exit=%d (%s), want 0", rep.ExitCode, rep.RootCause)
		}
		if !rep.Stages.HTTP.HTTP3Advertised || !strings.Contains(rep.Stages.HTTP.AltSvc, "h3=") {
			t.Fatalf("expected HTTP3Advertised=true and AltSvc, got %+v", rep.Stages.HTTP)
		}
	})
}

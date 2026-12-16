package probe

import (
	"context"
	"crypto/tls"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

func startLoopbackOCSPResponder(t *testing.T, pki *testPKI, revokedSerial *big.Int) (string, func()) {
	t.Helper()
	port, stop := startHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		if revokedSerial != nil && req.SerialNumber.Cmp(revokedSerial) == 0 {
			tmpl.Status = ocsp.Revoked
			tmpl.RevokedAt = now.Add(-2 * time.Hour)
			tmpl.RevocationReason = ocsp.KeyCompromise
		}

		der, err := ocsp.CreateResponse(pki.IntermediateCert, pki.IntermediateCert, tmpl, pki.IntermediateKey)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(der)
	}))
	return "http://127.0.0.1:" + port + "/ocsp", stop
}

func TestLoopbackOCSPCheck(t *testing.T) {
	pki := newTestPKI(t)
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("good OCSP response keeps exit 0", func(t *testing.T) {
		ocspURL, stopOCSP := startLoopbackOCSPResponder(t, pki, nil)
		defer stopOCSP()

		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:          "127.0.0.1",
			ips:         []net.IP{net.ParseIP("127.0.0.1")},
			ocspServers: []string{ocspURL},
		})
		port, stopTLS := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		}, okHandler)
		defer stopTLS()

		opts := baseTestOpts(t, pki)
		opts.CheckOCSP = true
		rep := Run(context.Background(), "https://127.0.0.1:"+port, opts)
		if rep.ExitCode != diag.ExitOK {
			t.Fatalf("got exit=%d (%s: %s), want 0", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if rep.Stages.TLS.OCSP == nil || rep.Stages.TLS.OCSP.Status != "good" {
			t.Fatalf("expected OCSP good, got %+v", rep.Stages.TLS.OCSP)
		}
	})

	t.Run("revoked OCSP response fails with exit 5 cert_revoked", func(t *testing.T) {
		// Create placeholder responder first using URL, then compare leaf serial via pointer.
		var revokedSerial *big.Int
		portOCSP, stopOCSP := startHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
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
			if revokedSerial != nil && req.SerialNumber.Cmp(revokedSerial) == 0 {
				tmpl.Status = ocsp.Revoked
				tmpl.RevokedAt = now.Add(-3 * time.Hour)
				tmpl.RevocationReason = ocsp.KeyCompromise
			}
			der, err := ocsp.CreateResponse(pki.IntermediateCert, pki.IntermediateCert, tmpl, pki.IntermediateKey)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/ocsp-response")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(der)
		}))
		defer stopOCSP()

		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:          "127.0.0.1",
			ips:         []net.IP{net.ParseIP("127.0.0.1")},
			ocspServers: []string{"http://127.0.0.1:" + portOCSP + "/ocsp"},
		})
		revokedSerial = leaf.SerialNumber

		portTLS, stopTLS := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		}, okHandler)
		defer stopTLS()

		opts := baseTestOpts(t, pki)
		opts.CheckOCSP = true
		rep := Run(context.Background(), "https://127.0.0.1:"+portTLS, opts)
		if rep.ExitCode != diag.ExitTLS || rep.RootCauseCode != "cert_revoked" {
			t.Fatalf("got exit=%d code=%q (%s), want 5/cert_revoked", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
		if rep.Stages.TLS.OCSP == nil || rep.Stages.TLS.OCSP.RevocationReason != "keyCompromise" {
			t.Fatalf("expected revocation reason keyCompromise, got %+v", rep.Stages.TLS.OCSP)
		}
	})

	t.Run("unreachable OCSP responder warns with exit 1 ocsp_unreachable", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		closedAddr := ln.Addr().String()
		_ = ln.Close()

		leaf, key, _, _ := pki.issueLeaf(t, leafSpec{
			cn:          "127.0.0.1",
			ips:         []net.IP{net.ParseIP("127.0.0.1")},
			ocspServers: []string{"http://" + closedAddr + "/ocsp"},
		})
		portTLS, stopTLS := startTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.tlsCert(t, leaf, key, pki.IntermediateCert)},
		}, okHandler)
		defer stopTLS()

		opts := baseTestOpts(t, pki)
		opts.CheckOCSP = true
		rep := Run(context.Background(), "https://127.0.0.1:"+portTLS, opts)
		if rep.ExitCode != diag.ExitWarn || rep.RootCauseCode != "ocsp_unreachable" {
			t.Fatalf("got exit=%d code=%q (%s), want 1/ocsp_unreachable", rep.ExitCode, rep.RootCauseCode, rep.RootCause)
		}
	})
}

package probe

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

const (
	maxOCSPRespBytes = 128 * 1024
	maxCRLRespBytes  = 10 * 1024 * 1024
)

func checkOCSP(
	ctx context.Context,
	certs []*x509.Certificate,
	extraRoots []*x509.Certificate,
	stapled []byte,
	proxy *ProxyDecision,
	opts Options,
) *diag.OCSPResult {
	if len(certs) == 0 {
		return &diag.OCSPResult{Checked: false, Status: "skipped", Error: "no server certificates presented"}
	}
	leaf := certs[0]
	issuer := findIssuerCert(leaf, certs[1:], extraRoots)

	if len(stapled) > 0 && issuer != nil {
		resp, err := ocsp.ParseResponseForCert(stapled, leaf, issuer)
		if err == nil {
			return ocspRespToResult(resp, "stapled", true)
		}
	}

	if len(leaf.OCSPServer) == 0 {
		if len(leaf.CRLDistributionPoints) > 0 {
			return checkCRL(ctx, leaf, issuer, proxy, opts)
		}
		return &diag.OCSPResult{
			Checked: false,
			Status:  "skipped",
			Error:   "leaf certificate contains no OCSP responder or CRL distribution point URL",
		}
	}

	responderURL := leaf.OCSPServer[0]
	if issuer == nil {
		return &diag.OCSPResult{
			Checked:      true,
			Method:       "ocsp",
			ResponderURL: responderURL,
			Status:       "skipped",
			Error:        "issuer certificate not present in chain",
		}
	}

	reqDER, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		return &diag.OCSPResult{
			Checked:      true,
			Method:       "ocsp",
			ResponderURL: responderURL,
			Status:       "error",
			Error:        fmt.Sprintf("failed to build OCSP request: %v", err),
		}
	}

	timeout := opts.Timeout
	if timeout > 5*time.Second {
		timeout = 5 * time.Second
	}
	ocspCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := buildOCSPHTTPClient(proxy, opts, timeout)
	req, err := http.NewRequestWithContext(ocspCtx, http.MethodPost, responderURL, bytes.NewReader(reqDER))
	if err != nil {
		return &diag.OCSPResult{
			Checked:      true,
			Method:       "ocsp",
			ResponderURL: responderURL,
			Status:       "error",
			Error:        err.Error(),
		}
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	req.Header.Set("Accept", "application/ocsp-response")

	httpResp, err := client.Do(req)
	if err != nil {
		return &diag.OCSPResult{
			Checked:      true,
			Method:       "ocsp",
			ResponderURL: responderURL,
			Status:       "error",
			Error:        err.Error(),
		}
	}
	defer func() { _ = httpResp.Body.Close() }()

	if httpResp.StatusCode != http.StatusOK {
		return &diag.OCSPResult{
			Checked:      true,
			Method:       "ocsp",
			ResponderURL: responderURL,
			Status:       "error",
			Error:        fmt.Sprintf("OCSP responder returned HTTP %d", httpResp.StatusCode),
		}
	}

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, maxOCSPRespBytes))
	if err != nil {
		return &diag.OCSPResult{
			Checked:      true,
			Method:       "ocsp",
			ResponderURL: responderURL,
			Status:       "error",
			Error:        err.Error(),
		}
	}

	parsed, err := ocsp.ParseResponseForCert(body, leaf, issuer)
	if err != nil {
		return &diag.OCSPResult{
			Checked:      true,
			Method:       "ocsp",
			ResponderURL: responderURL,
			Status:       "error",
			Error:        fmt.Sprintf("invalid OCSP response: %v", err),
		}
	}

	return ocspRespToResult(parsed, responderURL, false)
}

func checkCRL(ctx context.Context, leaf, issuer *x509.Certificate, proxy *ProxyDecision, opts Options) *diag.OCSPResult {
	crlURL := leaf.CRLDistributionPoints[0]
	timeout := opts.Timeout
	if timeout > 8*time.Second {
		timeout = 8 * time.Second
	}
	crlCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := buildOCSPHTTPClient(proxy, opts, timeout)
	req, err := http.NewRequestWithContext(crlCtx, http.MethodGet, crlURL, nil)
	if err != nil {
		return &diag.OCSPResult{Checked: true, Method: "crl", ResponderURL: crlURL, Status: "error", Error: err.Error()}
	}
	resp, err := client.Do(req)
	if err != nil {
		return &diag.OCSPResult{Checked: true, Method: "crl", ResponderURL: crlURL, Status: "error", Error: err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return &diag.OCSPResult{
			Checked:      true,
			Method:       "crl",
			ResponderURL: crlURL,
			Status:       "error",
			Error:        fmt.Sprintf("CRL endpoint returned HTTP %d", resp.StatusCode),
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCRLRespBytes))
	if err != nil {
		return &diag.OCSPResult{Checked: true, Method: "crl", ResponderURL: crlURL, Status: "error", Error: err.Error()}
	}

	crl, err := x509.ParseRevocationList(body)
	if err != nil {
		return &diag.OCSPResult{
			Checked:      true,
			Method:       "crl",
			ResponderURL: crlURL,
			Status:       "error",
			Error:        fmt.Sprintf("invalid CRL: %v", err),
		}
	}

	if issuer != nil {
		if sigErr := crl.CheckSignatureFrom(issuer); sigErr != nil {
			return &diag.OCSPResult{
				Checked:      true,
				Method:       "crl",
				ResponderURL: crlURL,
				Status:       "error",
				Error:        fmt.Sprintf("CRL signature verification failed: %v", sigErr),
			}
		}
	}

	res := &diag.OCSPResult{
		Checked:      true,
		Method:       "crl",
		ResponderURL: crlURL,
		Status:       "good",
	}
	if !crl.ThisUpdate.IsZero() {
		t := crl.ThisUpdate.UTC()
		res.ThisUpdate = &t
	}
	if !crl.NextUpdate.IsZero() {
		t := crl.NextUpdate.UTC()
		res.NextUpdate = &t
	}

	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber != nil && entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			res.Status = "revoked"
			if !entry.RevocationTime.IsZero() {
				t := entry.RevocationTime.UTC()
				res.RevokedAt = &t
			}
			res.RevocationReason = revocationReasonName(entry.ReasonCode)
			return res
		}
	}
	return res
}

func buildOCSPHTTPClient(proxy *ProxyDecision, opts Options, timeout time.Duration) *http.Client {
	transport := &http.Transport{
		DisableKeepAlives: true,
	}
	if proxy != nil && proxy.Active && proxy.ParsedURL != nil {
		if proxy.IsSOCKS5() {
			proxyAddr := net.JoinHostPort(proxy.ParsedURL.Hostname(), defaultPortForProxy(proxy.ParsedURL))
			proxyDec := proxy
			transport.DialContext = func(dCtx context.Context, _, addr string) (net.Conn, error) {
				return dialSOCKS5(dCtx, proxyAddr, proxyDec, addr, opts.DialContext)
			}
		} else {
			proxyURL := proxy.ParsedURL
			transport.Proxy = func(_ *http.Request) (*url.URL, error) {
				return proxyURL, nil
			}
			transport.DialContext = opts.DialContext
		}
	} else {
		transport.DialContext = opts.DialContext
	}
	return &http.Client{Transport: transport, Timeout: timeout}
}

func defaultPortForProxy(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch u.Scheme {
	case "https":
		return "443"
	case "socks5", "socks5h":
		return "1080"
	default:
		return "80"
	}
}

func findIssuerCert(leaf *x509.Certificate, chain []*x509.Certificate, extra []*x509.Certificate) *x509.Certificate {
	for _, list := range [][]*x509.Certificate{chain, extra} {
		for _, c := range list {
			if c == nil || c.Equal(leaf) {
				continue
			}
			if bytes.Equal(leaf.RawIssuer, c.RawSubject) && leaf.CheckSignatureFrom(c) == nil {
				return c
			}
		}
	}
	return nil
}

func ocspRespToResult(resp *ocsp.Response, responderURL string, fromStaple bool) *diag.OCSPResult {
	res := &diag.OCSPResult{
		Checked:      true,
		Method:       "ocsp",
		ResponderURL: responderURL,
		FromStaple:   fromStaple,
	}
	if !resp.ProducedAt.IsZero() {
		t := resp.ProducedAt.UTC()
		res.ProducedAt = &t
	}
	if !resp.ThisUpdate.IsZero() {
		t := resp.ThisUpdate.UTC()
		res.ThisUpdate = &t
	}
	if !resp.NextUpdate.IsZero() {
		t := resp.NextUpdate.UTC()
		res.NextUpdate = &t
	}

	switch resp.Status {
	case ocsp.Good:
		res.Status = "good"
	case ocsp.Revoked:
		res.Status = "revoked"
		if !resp.RevokedAt.IsZero() {
			t := resp.RevokedAt.UTC()
			res.RevokedAt = &t
		}
		res.RevocationReason = revocationReasonName(resp.RevocationReason)
	default:
		res.Status = "unknown"
	}
	return res
}

func revocationReasonName(code int) string {
	switch code {
	case ocsp.Unspecified:
		return "unspecified"
	case ocsp.KeyCompromise:
		return "keyCompromise"
	case ocsp.CACompromise:
		return "cACompromise"
	case ocsp.AffiliationChanged:
		return "affiliationChanged"
	case ocsp.Superseded:
		return "superseded"
	case ocsp.CessationOfOperation:
		return "cessationOfOperation"
	case ocsp.CertificateHold:
		return "certificateHold"
	case ocsp.RemoveFromCRL:
		return "removeFromCRL"
	case ocsp.PrivilegeWithdrawn:
		return "privilegeWithdrawn"
	case ocsp.AACompromise:
		return "aACompromise"
	default:
		return fmt.Sprintf("reason(%d)", code)
	}
}

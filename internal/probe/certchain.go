package probe

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

// AnalyzePresentation inspects the wire-order certificate slice sent by the server
// without chasing AIA network URLs, catching missing intermediates and ordering issues.
func AnalyzePresentation(certs []*x509.Certificate) []diag.PresentationIssue {
	if len(certs) == 0 {
		return nil
	}

	var issues []diag.PresentationIssue
	seen := make(map[string]bool, len(certs))
	distinct := make([]*x509.Certificate, 0, len(certs))

	for _, c := range certs {
		if c == nil {
			continue
		}
		fp := certFingerprint(c)
		if seen[fp] {
			issues = append(issues, diag.PresentationIssue{
				Code:    "duplicate",
				Subject: certDisplayName(c),
				Detail:  fmt.Sprintf("Certificate %q was sent more than once in the TLS handshake.", certDisplayName(c)),
			})
			continue
		}
		seen[fp] = true
		distinct = append(distinct, c)
	}

	if len(distinct) == 0 {
		return issues
	}

	for _, c := range distinct {
		if isGenuinelySelfSigned(c) && len(distinct) > 1 {
			issues = append(issues, diag.PresentationIssue{
				Code:    "redundant_root",
				Subject: certDisplayName(c),
				Detail:  fmt.Sprintf("Server included self-signed root %q; clients ignore it and it adds handshake bytes.", certDisplayName(c)),
			})
		}
	}

	sorted, leafFirstOrder := sortChainLeafFirst(distinct)
	if len(distinct) > 1 && !leafFirstOrder && len(sorted) > 1 {
		issues = append(issues, diag.PresentationIssue{
			Code:   "out_of_order",
			Detail: "Server sent certificates out of RFC 8446 leaf-first order.",
		})
	}

	inChain := make(map[string]bool, len(sorted))
	for _, c := range sorted {
		inChain[certFingerprint(c)] = true
	}
	for _, c := range distinct {
		if !inChain[certFingerprint(c)] {
			issues = append(issues, diag.PresentationIssue{
				Code:    "unrelated",
				Subject: certDisplayName(c),
				Detail:  fmt.Sprintf("Certificate %q does not belong to the leaf certificate chain.", certDisplayName(c)),
			})
		}
	}

	if len(sorted) > 0 {
		terminus := sorted[len(sorted)-1]
		if !isGenuinelySelfSigned(terminus) && !terminus.IsCA {
			detail := fmt.Sprintf("Chain stops at non-CA certificate %q; its issuer (%s) was not sent.", certDisplayName(terminus), terminus.Issuer.String())
			if len(terminus.IssuingCertificateURL) > 0 {
				detail += " Browsers fetch the AIA URL, but Go, curl, and Node fail."
			}
			issues = append(issues, diag.PresentationIssue{
				Code:    "missing_intermediate",
				Subject: certDisplayName(terminus),
				Detail:  detail,
				AIAURLs: append([]string(nil), terminus.IssuingCertificateURL...),
			})
		}
	}

	return issues
}

func sortChainLeafFirst(distinct []*x509.Certificate) ([]*x509.Certificate, bool) {
	if len(distinct) == 0 {
		return nil, true
	}

	leaf := pickLeafCandidate(distinct)
	sorted := []*x509.Certificate{leaf}
	used := map[string]bool{certFingerprint(leaf): true}

	cur := leaf
	for {
		if isGenuinelySelfSigned(cur) {
			break
		}
		var next *x509.Certificate
		for _, cand := range distinct {
			if used[certFingerprint(cand)] {
				continue
			}
			if bytes.Equal(cur.RawIssuer, cand.RawSubject) && cur.CheckSignatureFrom(cand) == nil {
				next = cand
				break
			}
		}
		if next == nil {
			// Fallback to subject/issuer DN match if signature check is unsupported.
			for _, cand := range distinct {
				if used[certFingerprint(cand)] {
					continue
				}
				if bytes.Equal(cur.RawIssuer, cand.RawSubject) {
					next = cand
					break
				}
			}
		}
		if next == nil {
			break
		}
		sorted = append(sorted, next)
		used[certFingerprint(next)] = true
		cur = next
	}

	inWireOrder := len(sorted) <= len(distinct)
	if inWireOrder {
		for i := range sorted {
			if !sorted[i].Equal(distinct[i]) {
				inWireOrder = false
				break
			}
		}
	}
	return sorted, inWireOrder
}

func pickLeafCandidate(distinct []*x509.Certificate) *x509.Certificate {
	// Prefer a non-CA cert that did not issue any other cert in the bundle.
	for _, c := range distinct {
		if !c.IsCA {
			return c
		}
	}
	return distinct[0]
}

func isGenuinelySelfSigned(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return false
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func hasMissingIntermediateIssue(issues []diag.PresentationIssue) bool {
	for _, issue := range issues {
		if issue.Code == "missing_intermediate" {
			return true
		}
	}
	return false
}

func certFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func certDisplayName(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	if cert.Subject.CommonName != "" {
		return cert.Subject.CommonName
	}
	if len(cert.DNSNames) > 0 {
		return cert.DNSNames[0]
	}
	return cert.Subject.String()
}

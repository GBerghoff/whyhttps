package probe

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/redact"
)

// AnalyzePresentation inspects the wire-order certificate slice sent by the server
// without chasing AIA network URLs, catching missing intermediates and ordering issues.
func AnalyzePresentation(certs []*x509.Certificate) []diag.PresentationIssue {
	if len(certs) == 0 {
		return nil
	}

	var issues []diag.PresentationIssue
	seen := make(map[[32]byte]bool, len(certs))
	distinct := make([]*x509.Certificate, 0, len(certs))

	for _, c := range certs {
		if c == nil {
			continue
		}
		sum := sha256.Sum256(c.Raw)
		if seen[sum] {
			name := certDisplayName(c)
			issues = append(issues, diag.PresentationIssue{
				Code:    "duplicate",
				Subject: name,
				Detail:  fmt.Sprintf("Certificate %q was sent more than once in the TLS handshake.", name),
			})
			continue
		}
		seen[sum] = true
		distinct = append(distinct, c)
	}

	if len(distinct) == 0 {
		return issues
	}

	for _, c := range distinct {
		if isGenuinelySelfSigned(c) && len(distinct) > 1 {
			name := certDisplayName(c)
			issues = append(issues, diag.PresentationIssue{
				Code:    "redundant_root",
				Subject: name,
				Detail:  fmt.Sprintf("Server included self-signed root %q; clients ignore it and it adds handshake bytes.", name),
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

	inChain := make(map[*x509.Certificate]bool, len(sorted))
	for _, c := range sorted {
		inChain[c] = true
	}
	for _, c := range distinct {
		if !inChain[c] {
			name := certDisplayName(c)
			issues = append(issues, diag.PresentationIssue{
				Code:    "unrelated",
				Subject: name,
				Detail:  fmt.Sprintf("Certificate %q does not belong to the leaf certificate chain.", name),
			})
		}
	}

	if len(sorted) > 0 {
		terminus := sorted[len(sorted)-1]
		if !isGenuinelySelfSigned(terminus) && !terminus.IsCA {
			name := certDisplayName(terminus)
			issuer := redact.SanitizeTerminal(terminus.Issuer.String())
			detail := fmt.Sprintf("Chain stops at non-CA certificate %q; its issuer (%s) was not sent.", name, issuer)
			if len(terminus.IssuingCertificateURL) > 0 {
				detail += " Browsers fetch the AIA URL, but Go, curl, and Node fail."
			}
			issues = append(issues, diag.PresentationIssue{
				Code:    "missing_intermediate",
				Subject: name,
				Detail:  detail,
				AIAURLs: redact.SanitizeSlice(terminus.IssuingCertificateURL),
			})
		}
	}

	return issues
}

func sortChainLeafFirst(distinct []*x509.Certificate) ([]*x509.Certificate, bool) {
	if len(distinct) == 0 {
		return nil, true
	}

	leafIdx := pickLeafCandidateIndex(distinct)
	sorted := make([]*x509.Certificate, 0, len(distinct))
	used := make([]bool, len(distinct))

	sorted = append(sorted, distinct[leafIdx])
	used[leafIdx] = true

	cur := distinct[leafIdx]
	for !isGenuinelySelfSigned(cur) {
		nextIdx := -1
		for i, cand := range distinct {
			if used[i] {
				continue
			}
			if bytes.Equal(cur.RawIssuer, cand.RawSubject) && cur.CheckSignatureFrom(cand) == nil {
				nextIdx = i
				break
			}
		}
		if nextIdx < 0 {
			// Fallback to subject/issuer DN match if signature check is unsupported.
			for i, cand := range distinct {
				if used[i] {
					continue
				}
				if bytes.Equal(cur.RawIssuer, cand.RawSubject) {
					nextIdx = i
					break
				}
			}
		}
		if nextIdx < 0 {
			break
		}
		sorted = append(sorted, distinct[nextIdx])
		used[nextIdx] = true
		cur = distinct[nextIdx]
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

func pickLeafCandidateIndex(distinct []*x509.Certificate) int {
	for i, c := range distinct {
		if !c.IsCA {
			return i
		}
	}
	return 0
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
		return redact.SanitizeTerminal(cert.Subject.CommonName)
	}
	if len(cert.DNSNames) > 0 {
		return redact.SanitizeTerminal(cert.DNSNames[0])
	}
	return redact.SanitizeTerminal(cert.Subject.String())
}

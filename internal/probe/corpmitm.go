package probe

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
)

type mitmSignature struct {
	vendor string
	match  func(haystack string) bool
}

var mitmSignatures = []mitmSignature{
	{vendor: "Zscaler", match: containsAny("zscaler")},
	{vendor: "Netskope", match: containsAny("netskope")},
	{vendor: "Palo Alto Networks", match: containsAny("palo alto", "pan-os")},
	{vendor: "Fortinet", match: containsAny("fortinet", "fortigate")},
	{vendor: "Cloudflare Zero Trust", match: matchCloudflareZeroTrust},
	{vendor: "Cisco Umbrella", match: containsAny("cisco umbrella", "opendns")},
	{vendor: "Cato Networks", match: containsAny("cato networks")},
	{vendor: "Check Point", match: containsAny("check point")},
	{vendor: "Forcepoint", match: containsAny("forcepoint")},
	{vendor: "McAfee / Skyhigh", match: containsAny("mcafee", "skyhigh")},
	{vendor: "BlueCoat / ProxySG", match: containsAny("bluecoat", "blue coat", "proxysg", "symantec web security service")},
}

func containsAny(needles ...string) func(string) bool {
	return func(h string) bool {
		for _, n := range needles {
			if strings.Contains(h, n) {
				return true
			}
		}
		return false
	}
}

// matchCloudflareZeroTrust matches Cloudflare Zero Trust / Gateway / WARP inspection CAs
// without matching standard Cloudflare CDN origin/edge certificates (e.g. Cloudflare Inc ECC CA-3).
func matchCloudflareZeroTrust(h string) bool {
	if strings.Contains(h, "cloudflare gateway") ||
		strings.Contains(h, "cloudflare zero trust") ||
		strings.Contains(h, "cloudflare warp") {
		return true
	}
	return strings.Contains(h, "cloudflare") && strings.Contains(h, "gateway ca")
}

// DetectCorporateMITM inspects peer certificates and issuers for known enterprise
// TLS inspection / MITM proxy root or intermediate names.
func DetectCorporateMITM(certs []*x509.Certificate) (detected bool, vendor string, issuer string) {
	if len(certs) == 0 {
		return false, "", ""
	}

	type candidate struct {
		label string
		text  string
	}

	var candidates []candidate
	for i, c := range certs {
		if c == nil {
			continue
		}
		candidates = append(candidates, candidate{
			label: c.Issuer.String(),
			text:  pkixLowerText(c.Issuer),
		})
		if i > 0 {
			candidates = append(candidates, candidate{
				label: c.Subject.String(),
				text:  pkixLowerText(c.Subject),
			})
		}
	}

	for _, cand := range candidates {
		for _, sig := range mitmSignatures {
			if sig.match(cand.text) {
				return true, sig.vendor, cand.label
			}
		}
	}
	return false, "", ""
}

func pkixLowerText(name pkix.Name) string {
	var parts []string
	if name.CommonName != "" {
		parts = append(parts, name.CommonName)
	}
	parts = append(parts, name.Organization...)
	parts = append(parts, name.OrganizationalUnit...)
	if s := name.String(); s != "" {
		parts = append(parts, s)
	}
	return strings.ToLower(strings.Join(parts, " "))
}

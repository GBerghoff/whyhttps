// Package diag holds diagnostic report types, exit codes, and failure classification.
package diag

import "time"

// SchemaVersion identifies the JSON output contract version.
const SchemaVersion = "1"

// Exit codes returned by whyhttps.
const (
	ExitOK      = 0 // Healthy, no warnings
	ExitWarn    = 1 // Reachable and verified, with warnings
	ExitUsage   = 2 // Invalid CLI usage, flags, or target URL
	ExitDNS     = 3 // DNS resolution failed
	ExitConnect = 4 // TCP or proxy connection failed
	ExitTLS     = 5 // TLS handshake or X.509 certificate verification failed
	ExitHTTP    = 6 // HTTP 4xx/5xx error or redirect loop
	ExitCORS    = 7 // CORS preflight check failed
)

// Stage status constants.
const (
	StatusOK   = "ok"
	StatusWarn = "warn"
	StatusFail = "fail"
	StatusSkip = "skip"
)

// Verdict constants.
const (
	VerdictOK   = "ok"
	VerdictWarn = "warn"
	VerdictFail = "fail"
)

// Report is the top-level diagnostic result for a single target.
type Report struct {
	SchemaVersion     string        `json:"schema_version"`
	Target            TargetSummary `json:"target"`
	Verdict           string        `json:"verdict"`
	ExitCode          int           `json:"exit_code"`
	RootCauseCode     string        `json:"root_cause_code"`
	RootCause         string        `json:"root_cause"`
	Remediation       string        `json:"remediation"`
	TimingsMs         TimingsMs     `json:"timings_ms"`
	Warnings          []Warning     `json:"warnings"`
	Stages            Stages        `json:"stages"`
	WarnDays          int           `json:"-"`
	DisableExpiryWarn bool          `json:"-"`
}

// TargetSummary describes the normalized target with secrets redacted.
type TargetSummary struct {
	Raw           string `json:"raw"`
	URL           string `json:"url"`
	Scheme        string `json:"scheme"`
	StartTLS      string `json:"starttls,omitempty"`
	Host          string `json:"host"`
	Port          string `json:"port"`
	SNI           string `json:"sni,omitempty"`
	IsIP          bool   `json:"is_ip"`
	SchemeAssumed bool   `json:"scheme_assumed"`
}

// TimingsMs holds stage durations in milliseconds.
type TimingsMs struct {
	DNS      float64 `json:"dns"`
	TCP      float64 `json:"tcp"`
	TLS      float64 `json:"tls"`
	TTFB     float64 `json:"ttfb"`
	Transfer float64 `json:"transfer"`
	HTTP3    float64 `json:"http3,omitempty"`
	Total    float64 `json:"total"`
}

// Warning captures a non-fatal diagnostic finding.
type Warning struct {
	Code    string `json:"code"`
	Stage   string `json:"stage"`
	Message string `json:"message"`
}

// Stages groups the outputs of each diagnostic pipeline step.
type Stages struct {
	Env   *EnvStage   `json:"env,omitempty"`
	DNS   *DNSStage   `json:"dns,omitempty"`
	TCP   *TCPStage   `json:"tcp,omitempty"`
	TLS   *TLSStage   `json:"tls,omitempty"`
	HTTP  *HTTPStage  `json:"http,omitempty"`
	HTTP3 *HTTP3Stage `json:"http3,omitempty"`
	CORS  *CORSStage  `json:"cors,omitempty"`
}

// EnvStage reports local overrides from hosts files, proxies, and TLS env vars.
type EnvStage struct {
	Status                   string            `json:"status"`
	DurationMs               float64           `json:"duration_ms"`
	HostsFile                string            `json:"hosts_file,omitempty"`
	HostsMatches             []HostsMatch      `json:"hosts_matches,omitempty"`
	ProxyActive              bool              `json:"proxy_active"`
	ProxyScheme              string            `json:"proxy_scheme,omitempty"`
	ProxyURL                 string            `json:"proxy_url,omitempty"`
	ProxyEnvVar              string            `json:"proxy_env_var,omitempty"`
	ProxyCredentialsRedacted bool              `json:"proxy_credentials_redacted,omitempty"`
	NoProxyMatched           bool              `json:"no_proxy_matched,omitempty"`
	NoProxyRule              string            `json:"no_proxy_rule,omitempty"`
	SSLCertFile              string            `json:"ssl_cert_file,omitempty"`
	SSLCertFileExists        bool              `json:"ssl_cert_file_exists,omitempty"`
	SSLCertDir               string            `json:"ssl_cert_dir,omitempty"`
	SSLCertDirExists         bool              `json:"ssl_cert_dir_exists,omitempty"`
	OtherCAEnvVars           map[string]string `json:"other_ca_env_vars,omitempty"`
	Error                    string            `json:"error,omitempty"`
}

// HostsMatch describes a matching entry in the local hosts file.
type HostsMatch struct {
	IP   string `json:"ip"`
	Host string `json:"host"`
	Line int    `json:"line"`
}

// DNSStage reports name resolution results and address hints.
type DNSStage struct {
	Status     string   `json:"status"`
	DurationMs float64  `json:"duration_ms"`
	Skipped    bool     `json:"skipped,omitempty"`
	SkipReason string   `json:"skip_reason,omitempty"`
	QueryHost  string   `json:"query_host,omitempty"`
	ViaProxy   bool     `json:"via_proxy,omitempty"`
	CNAME      string   `json:"cname,omitempty"`
	IPv4       []string `json:"ipv4,omitempty"`
	IPv6       []string `json:"ipv6,omitempty"`
	Hints      []string `json:"hints,omitempty"`
	ErrorKind  string   `json:"error_kind,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// FamilyProbe records TCP reachability for a single IP address family.
type FamilyProbe struct {
	IP         string  `json:"ip"`
	Reachable  bool    `json:"reachable"`
	DurationMs float64 `json:"duration_ms"`
	ErrorKind  string  `json:"error_kind,omitempty"`
	Error      string  `json:"error,omitempty"`
}

// TCPStage reports direct or proxied TCP connectivity and Happy-Eyeballs checks.
type TCPStage struct {
	Status          string       `json:"status"`
	DurationMs      float64      `json:"duration_ms"`
	ConnectedIP     string       `json:"connected_ip,omitempty"`
	ConnectedFamily string       `json:"connected_family,omitempty"`
	IPv4            *FamilyProbe `json:"ipv4,omitempty"`
	IPv6            *FamilyProbe `json:"ipv6,omitempty"`
	IPv6Blackhole   bool         `json:"ipv6_blackhole,omitempty"`
	IPv6Fallback    bool         `json:"ipv6_fallback,omitempty"`
	ProxyStatusCode int          `json:"proxy_status_code,omitempty"`
	ProxyStatus     string       `json:"proxy_status,omitempty"`
	ErrorKind       string       `json:"error_kind,omitempty"`
	Error           string       `json:"error,omitempty"`
}

// TLSStage reports handshake parameters, X.509 certificate chain, and verification status.
type TLSStage struct {
	Status              string              `json:"status"`
	DurationMs          float64             `json:"duration_ms"`
	Skipped             bool                `json:"skipped,omitempty"`
	SkipReason          string              `json:"skip_reason,omitempty"`
	StartTLSProtocol    string              `json:"starttls_protocol,omitempty"`
	StartTLSBanner      string              `json:"starttls_banner,omitempty"`
	Version             string              `json:"version,omitempty"`
	CipherSuite         string              `json:"cipher_suite,omitempty"`
	ALPN                string              `json:"alpn,omitempty"`
	ServerName          string              `json:"server_name,omitempty"`
	OCSPStapled         bool                `json:"ocsp_stapled,omitempty"`
	Verified            bool                `json:"verified"`
	ClientCertRequested bool                `json:"client_cert_requested,omitempty"`
	ClientCertSent      bool                `json:"client_cert_sent,omitempty"`
	AcceptableCAs       []string            `json:"acceptable_cas,omitempty"`
	Certificates        []CertInfo          `json:"certificates,omitempty"`
	PresentationIssues  []PresentationIssue `json:"presentation_issues,omitempty"`
	CorporateMITM       *CorporateMITMInfo  `json:"corporate_mitm,omitempty"`
	PQFallback          bool                `json:"pq_fallback,omitempty"`
	OCSP                *OCSPResult         `json:"ocsp,omitempty"`
	VerifyError         string              `json:"verify_error,omitempty"`
	ErrorKind           string              `json:"error_kind,omitempty"`
	Error               string              `json:"error,omitempty"`
}

// CorporateMITMInfo identifies an intercepting enterprise TLS inspection proxy certificate.
type CorporateMITMInfo struct {
	Detected bool   `json:"detected"`
	Vendor   string `json:"vendor"`
	Issuer   string `json:"issuer"`
	Trusted  bool   `json:"trusted"`
}

// OCSPResult records an opt-in certificate revocation check via OCSP or CRL.
type OCSPResult struct {
	Checked          bool       `json:"checked"`
	Method           string     `json:"method,omitempty"`
	ResponderURL     string     `json:"responder_url,omitempty"`
	Status           string     `json:"status"`
	ProducedAt       *time.Time `json:"produced_at,omitempty"`
	ThisUpdate       *time.Time `json:"this_update,omitempty"`
	NextUpdate       *time.Time `json:"next_update,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevocationReason string     `json:"revocation_reason,omitempty"`
	FromStaple       bool       `json:"from_staple,omitempty"`
	Error            string     `json:"error,omitempty"`
}

// CertInfo describes one certificate presented by the server.
type CertInfo struct {
	Index              int       `json:"index"`
	Role               string    `json:"role"`
	Subject            string    `json:"subject"`
	CommonName         string    `json:"common_name,omitempty"`
	Issuer             string    `json:"issuer"`
	IsCA               bool      `json:"is_ca"`
	IsSelfSigned       bool      `json:"is_self_signed"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	DaysRemaining      int       `json:"days_remaining"`
	SANs               []string  `json:"sans,omitempty"`
	AIAIssuingURLs     []string  `json:"aia_issuing_urls,omitempty"`
	KeyAlgorithm       string    `json:"key_algorithm,omitempty"`
	KeyBits            int       `json:"key_bits,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm,omitempty"`
	SHA256Fingerprint  string    `json:"sha256_fingerprint"`
}

// PresentationIssue describes a structural defect in the wire-order certificate chain.
type PresentationIssue struct {
	Code    string   `json:"code"`
	Subject string   `json:"subject,omitempty"`
	Detail  string   `json:"detail"`
	AIAURLs []string `json:"aia_urls,omitempty"`
}

// RedirectHop records a single HTTP request/response hop.
type RedirectHop struct {
	URL         string  `json:"url"`
	StatusCode  int     `json:"status_code"`
	Status      string  `json:"status"`
	Location    string  `json:"location,omitempty"`
	DurationMs  float64 `json:"duration_ms"`
	CrossOrigin bool    `json:"cross_origin,omitempty"`
	Downgrade   bool    `json:"downgrade,omitempty"`
}

// HTTPStage reports the HTTP exchange, redirect trace, and response metadata.
type HTTPStage struct {
	Status                 string            `json:"status"`
	DurationMs             float64           `json:"duration_ms"`
	Skipped                bool              `json:"skipped,omitempty"`
	SkipReason             string            `json:"skip_reason,omitempty"`
	ProbedInsecure         bool              `json:"probed_insecure,omitempty"`
	Method                 string            `json:"method,omitempty"`
	FinalURL               string            `json:"final_url,omitempty"`
	StatusCode             int               `json:"status_code,omitempty"`
	HTTPStatus             string            `json:"http_status,omitempty"`
	Protocol               string            `json:"protocol,omitempty"`
	Hops                   []RedirectHop     `json:"hops,omitempty"`
	RedirectLoop           bool              `json:"redirect_loop,omitempty"`
	DowngradedToHTTP       bool              `json:"downgraded_to_http,omitempty"`
	AuthStrippedOnRedirect bool              `json:"auth_stripped_on_redirect,omitempty"`
	PostRedirectedToGet    bool              `json:"post_redirected_to_get,omitempty"`
	Headers                map[string]string `json:"headers,omitempty"`
	ContentType            string            `json:"content_type,omitempty"`
	BodyBytes              int64             `json:"body_bytes,omitempty"`
	ResponsePreview        string            `json:"response_preview,omitempty"`
	AltSvc                 string            `json:"alt_svc,omitempty"`
	HTTP3Advertised        bool              `json:"http3_advertised,omitempty"`
	WAFDetected            bool              `json:"waf_detected,omitempty"`
	WAFVendor              string            `json:"waf_vendor,omitempty"`
	PlainHTTPOnHTTPSPort   bool              `json:"plain_http_on_https_port,omitempty"`
	ErrorKind              string            `json:"error_kind,omitempty"`
	Error                  string            `json:"error,omitempty"`
}

// HTTP3Stage reports opt-in QUIC/UDP HTTP/3 reachability and ALPN status.
type HTTP3Stage struct {
	Status      string  `json:"status"`
	Enabled     bool    `json:"enabled"`
	Skipped     bool    `json:"skipped,omitempty"`
	SkipReason  string  `json:"skip_reason,omitempty"`
	DurationMs  float64 `json:"duration_ms"`
	QUICMs      float64 `json:"quic_ms,omitempty"`
	ConnectedIP string  `json:"connected_ip,omitempty"`
	ALPN        string  `json:"alpn,omitempty"`
	TLSVersion  string  `json:"tls_version,omitempty"`
	StatusCode  int     `json:"status_code,omitempty"`
	HTTPStatus  string  `json:"http_status,omitempty"`
	Protocol    string  `json:"protocol,omitempty"`
	Verified    bool    `json:"verified"`
	UDPBlocked  bool    `json:"udp_blocked,omitempty"`
	ErrorKind   string  `json:"error_kind,omitempty"`
	Error       string  `json:"error,omitempty"`
}

// CORSStage reports an OPTIONS preflight simulation result.
type CORSStage struct {
	Status           string   `json:"status"`
	DurationMs       float64  `json:"duration_ms"`
	Enabled          bool     `json:"enabled"`
	Origin           string   `json:"origin,omitempty"`
	RequestMethod    string   `json:"request_method,omitempty"`
	RequestHeaders   []string `json:"request_headers,omitempty"`
	Credentials      bool     `json:"credentials,omitempty"`
	StatusCode       int      `json:"status_code,omitempty"`
	AllowOrigin      string   `json:"allow_origin,omitempty"`
	AllowMethods     string   `json:"allow_methods,omitempty"`
	AllowHeaders     string   `json:"allow_headers,omitempty"`
	AllowCredentials string   `json:"allow_credentials,omitempty"`
	Vary             string   `json:"vary,omitempty"`
	Passed           bool     `json:"passed"`
	FailureCode      string   `json:"failure_code,omitempty"`
	FailureReason    string   `json:"failure_reason,omitempty"`
	Error            string   `json:"error,omitempty"`
}

// CompareDiffItem represents one row in a target-to-target comparison.
type CompareDiffItem struct {
	Field     string `json:"field"`
	Primary   string `json:"primary"`
	Secondary string `json:"secondary"`
	Changed   bool   `json:"changed"`
}

// CompareReport holds two diagnostic reports and their structured differences.
type CompareReport struct {
	SchemaVersion string            `json:"schema_version"`
	ExitCode      int               `json:"exit_code"`
	Primary       *Report           `json:"primary"`
	Secondary     *Report           `json:"secondary"`
	Differences   []CompareDiffItem `json:"differences"`
}

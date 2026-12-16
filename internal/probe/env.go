package probe

import (
	"bufio"
	"os"
	"strings"
	"time"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/target"
)

var otherCAVars = []string{
	"NODE_EXTRA_CA_CERTS",
	"REQUESTS_CA_BUNDLE",
	"CURL_CA_BUNDLE",
}

// RunEnv inspects hosts overrides, proxy environment variables, and CA bundle env vars.
func RunEnv(t *target.Target, opts Options) (*diag.EnvStage, *ProxyDecision) {
	start := time.Now()
	opts = opts.withDefaults()

	stage := &diag.EnvStage{
		Status:    diag.StatusOK,
		HostsFile: opts.HostsFilePath,
	}

	if !t.IsIP && opts.HostsFilePath != "" {
		matches, err := lookupHostsFile(opts.HostsFilePath, t.Host)
		if err == nil {
			stage.HostsMatches = matches
		}
	}

	proxy := ResolveProxy(t.RawURL, opts.LookupEnv, opts.NoProxy, opts.ProxyURL)
	stage.ProxyActive = proxy.Active
	if proxy.ParsedURL != nil {
		stage.ProxyScheme = proxy.ParsedURL.Scheme
	}
	stage.ProxyURL = proxy.RedactedURL
	stage.ProxyEnvVar = proxy.EnvVar
	stage.ProxyCredentialsRedacted = proxy.HadCredentials
	stage.NoProxyMatched = proxy.NoProxyMatched
	stage.NoProxyRule = proxy.NoProxyRule

	if v := strings.TrimSpace(opts.LookupEnv("SSL_CERT_FILE")); v != "" {
		stage.SSLCertFile = v
		info, err := os.Stat(v)
		stage.SSLCertFileExists = err == nil && !info.IsDir()
	}
	if v := strings.TrimSpace(opts.LookupEnv("SSL_CERT_DIR")); v != "" {
		stage.SSLCertDir = v
		info, err := os.Stat(v)
		stage.SSLCertDirExists = err == nil && info.IsDir()
	}

	for _, name := range otherCAVars {
		if v := strings.TrimSpace(opts.LookupEnv(name)); v != "" {
			if stage.OtherCAEnvVars == nil {
				stage.OtherCAEnvVars = make(map[string]string)
			}
			stage.OtherCAEnvVars[name] = v
		}
	}

	stage.DurationMs = elapsedMs(start)
	return stage, proxy
}

func lookupHostsFile(path, host string) ([]diag.HostsMatch, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var matches []diag.HostsMatch
	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		for _, entry := range fields[1:] {
			if strings.EqualFold(entry, host) {
				matches = append(matches, diag.HostsMatch{
					IP:   ip,
					Host: entry,
					Line: lineNo,
				})
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return matches, err
	}
	return matches, nil
}

func elapsedMs(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}

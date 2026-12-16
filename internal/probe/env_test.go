package probe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GBerghoff/whyhttps/internal/target"
)

func TestResolveProxyAndRedaction(t *testing.T) {
	tgt, err := target.Parse("https://api.service.internal/v1", "")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	env := map[string]string{
		"HTTPS_PROXY": "http://alice:supersecret@proxy.corp:8080",
		"NO_PROXY":    "localhost,10.0.0.0/8,.local",
	}
	decision := ResolveProxy(tgt.RawURL, func(k string) string { return env[k] }, false, "")
	if !decision.Active {
		t.Fatal("expected proxy to be active")
	}
	if !decision.HadCredentials {
		t.Fatal("expected HadCredentials=true")
	}
	if strings.Contains(decision.RedactedURL, "supersecret") || strings.Contains(decision.RedactedURL, "alice") {
		t.Fatalf("proxy credentials leaked in %q", decision.RedactedURL)
	}
	if decision.RedactedURL != "http://[REDACTED]@proxy.corp:8080" {
		t.Fatalf("RedactedURL = %q, want http://[REDACTED]@proxy.corp:8080", decision.RedactedURL)
	}

	// NO_PROXY match disables proxy.
	env["NO_PROXY"] = "localhost, .service.internal"
	decision = ResolveProxy(tgt.RawURL, func(k string) string { return env[k] }, false, "")
	if decision.Active || !decision.NoProxyMatched {
		t.Fatalf("expected NO_PROXY match, got active=%v matched=%v", decision.Active, decision.NoProxyMatched)
	}

	// Explicit --proxy overrides NO_PROXY and env vars.
	decision = ResolveProxy(tgt.RawURL, func(k string) string { return env[k] }, false, "socks5h://bob:pw@socks.internal:1080")
	if !decision.Active || !decision.IsSOCKS5() || decision.EnvVar != "--proxy" || decision.RedactedURL != "socks5h://[REDACTED]@socks.internal:1080" {
		t.Fatalf("explicit --proxy decision unexpected: %+v", decision)
	}

	// --no-proxy bypasses env proxy.
	env["NO_PROXY"] = ""
	decision = ResolveProxy(tgt.RawURL, func(k string) string { return env[k] }, true, "")
	if decision.Active {
		t.Fatal("expected NoProxy flag to disable proxy")
	}
}

func TestRunEnvHostsAndCAOverrides(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "hosts")
	err := os.WriteFile(hostsPath, []byte("# comment\n127.0.0.1 localhost\n10.9.8.7 api.example.com\n"), 0o600)
	if err != nil {
		t.Fatalf("write hosts: %v", err)
	}
	caFile := filepath.Join(dir, "corp-ca.pem")
	if err := os.WriteFile(caFile, []byte("placeholder"), 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}

	tgt, err := target.Parse("https://api.example.com", "")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	envMap := map[string]string{
		"SSL_CERT_FILE":       caFile,
		"NODE_EXTRA_CA_CERTS": filepath.Join(dir, "node-ca.pem"),
	}

	stage, _ := RunEnv(tgt, Options{
		HostsFilePath: hostsPath,
		LookupEnv:     func(k string) string { return envMap[k] },
	})

	if len(stage.HostsMatches) != 1 || stage.HostsMatches[0].IP != "10.9.8.7" {
		t.Fatalf("HostsMatches = %+v, want 10.9.8.7", stage.HostsMatches)
	}
	if !stage.SSLCertFileExists {
		t.Fatal("expected SSLCertFileExists=true")
	}
	if stage.OtherCAEnvVars["NODE_EXTRA_CA_CERTS"] == "" {
		t.Fatal("expected NODE_EXTRA_CA_CERTS recorded")
	}
}

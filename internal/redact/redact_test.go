package redact

import (
	"net/http"
	"strings"
	"testing"
)

func TestURLRedaction(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		want        string
		wantChanged bool
		mustOmit    []string
	}{
		{
			name:        "clean url unchanged",
			input:       "https://example.com:8443/health?env=prod",
			want:        "https://example.com:8443/health?env=prod",
			wantChanged: false,
		},
		{
			name:        "userinfo redacted",
			input:       "https://alice:supersecret@example.com/api",
			want:        "https://[REDACTED]@example.com/api",
			wantChanged: true,
			mustOmit:    []string{"alice", "supersecret"},
		},
		{
			name:        "username only token redacted",
			input:       "https://ghp_secretTokenValue@github.com/repo",
			want:        "https://[REDACTED]@github.com/repo",
			wantChanged: true,
			mustOmit:    []string{"ghp_secretTokenValue"},
		},
		{
			name:        "sensitive query params redacted while keeping order",
			input:       "https://api.example.com/cb?foo=1&access_token=tok123&sig=abc&bar=2",
			want:        "https://api.example.com/cb?foo=1&access_token=[REDACTED]&sig=[REDACTED]&bar=2",
			wantChanged: true,
			mustOmit:    []string{"tok123", "abc"},
		},
		{
			name:        "presigned aws query param redacted",
			input:       "https://s3.example.com/obj?X-Amz-Security-Token=mySessionTok&part=1",
			want:        "https://s3.example.com/obj?X-Amz-Security-Token=[REDACTED]&part=1",
			wantChanged: true,
			mustOmit:    []string{"mySessionTok"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, changed := URL(tc.input)
			if changed != tc.wantChanged {
				t.Fatalf("URL(%q) changed = %v, want %v (got %q)", tc.input, changed, tc.wantChanged, got)
			}
			if got != tc.want {
				t.Fatalf("URL(%q) = %q, want %q", tc.input, got, tc.want)
			}
			for _, secret := range tc.mustOmit {
				if strings.Contains(got, secret) {
					t.Fatalf("URL(%q) leaked %q in %q", tc.input, secret, got)
				}
			}
		})
	}
}

func TestProxyURLRedaction(t *testing.T) {
	tests := []struct {
		input   string
		want    string
		hadCred bool
	}{
		{"http://proxy.internal:8080", "http://proxy.internal:8080", false},
		{"http://bob:hunter2@proxy.internal:8080", "http://[REDACTED]@proxy.internal:8080", true},
		{"socks5://bob:hunter2@proxy.internal:1080", "socks5://[REDACTED]@proxy.internal:1080", true},
		{"socks5h://bob:hunter2@proxy.internal:1080", "socks5h://[REDACTED]@proxy.internal:1080", true},
		{"bob:hunter2@proxy.internal:3128", "[REDACTED]@proxy.internal:3128", true},
		{"proxy.internal:3128", "proxy.internal:3128", false},
	}

	for _, tc := range tests {
		got, hadCred := ProxyURL(tc.input)
		if hadCred != tc.hadCred || got != tc.want {
			t.Errorf("ProxyURL(%q) = (%q, %v), want (%q, %v)", tc.input, got, hadCred, tc.want, tc.hadCred)
		}
		if strings.Contains(got, "hunter2") || strings.Contains(got, "bob") {
			t.Errorf("ProxyURL(%q) leaked credentials in %q", tc.input, got)
		}
	}
}

func TestHeadersRedaction(t *testing.T) {
	h := http.Header{}
	h.Add("Authorization", "Bearer my-secret-jwt")
	h.Add("Set-Cookie", "sid=abc123; HttpOnly")
	h.Add("X-Api-Key", "k_live_999")
	h.Add("Content-Type", "application/json")
	h.Add("WWW-Authenticate", `Bearer realm="example"`)

	got := Headers(h)
	if got["Authorization"] != Placeholder {
		t.Fatalf("Authorization = %q, want %s", got["Authorization"], Placeholder)
	}
	if got["Set-Cookie"] != Placeholder {
		t.Fatalf("Set-Cookie = %q, want %s", got["Set-Cookie"], Placeholder)
	}
	if got["X-Api-Key"] != Placeholder {
		t.Fatalf("X-Api-Key = %q, want %s", got["X-Api-Key"], Placeholder)
	}
	if got["Content-Type"] != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got["Content-Type"])
	}
	if got["Www-Authenticate"] != `Bearer realm="example"` {
		t.Fatalf("WWW-Authenticate should not be redacted, got %q", got["Www-Authenticate"])
	}
}

func TestSanitizeTerminalStripsANSIAndOSC52(t *testing.T) {
	clean := "CN=api.example.com,O=Example Corp"
	if got := SanitizeTerminal(clean); got != clean {
		t.Fatalf("SanitizeTerminal(%q) = %q, want unchanged", clean, got)
	}

	malicious := "evil.example\x1b]52;c;cHduZWQ=\x07\x1b[2J\x00\x9b31m"
	got := SanitizeTerminal(malicious)
	if strings.ContainsAny(got, "\x1b\x07\x00") || strings.ContainsRune(got, '\u009b') {
		t.Fatalf("SanitizeTerminal failed to strip control chars: %q", got)
	}
	if got != "evil.example]52;c;cHduZWQ=[2J31m" {
		t.Fatalf("unexpected sanitized output: %q", got)
	}
}

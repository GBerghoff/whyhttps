package redact

import (
	"testing"
	"unicode/utf8"
)

func FuzzRedactAndSanitize(f *testing.F) {
	seeds := []string{
		"https://alice:hunter2@api.example.com/v1?access_token=abc&ok=1",
		"socks5h://bob:pass@127.0.0.1:1080",
		"user:secret@proxy.corp:3128",
		"evil.example\x1b]52;c;cHduZWQ=\x07\x1b[2J\x9b31m",
		"://malformed@host/path?token=xyz",
		"plain-clean-ascii",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, input string) {
		_, _ = URL(input)
		_, _ = ProxyURL(input)

		cleaned := SanitizeTerminal(input)
		if SanitizeTerminal(cleaned) != cleaned {
			t.Fatalf("SanitizeTerminal not idempotent on %q -> %q", input, cleaned)
		}
		for i := 0; i < len(cleaned); {
			r, w := utf8.DecodeRuneInString(cleaned[i:])
			if (r == utf8.RuneError && w == 1) || isTerminalControl(r) {
				t.Fatalf("SanitizeTerminal(%q) left control/invalid byte at %d in %q", input, i, cleaned)
			}
			i += w
		}
	})
}

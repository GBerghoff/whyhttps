package target

import "testing"

func FuzzParseWithStartTLS(f *testing.F) {
	seeds := [][3]string{
		{"https://api.example.com:8443/v1/health?x=1", "", ""},
		{"api.example.com", "", ""},
		{"api.example.com:80/test", "", ""},
		{"[::1]:8443/ok", "localhost", ""},
		{"[fe80::1%eth0]:443", "", ""},
		{"fe80::1%eth0", "", ""},
		{"::1", "", ""},
		{"postgres://db.example.com:5432", "", "auto"},
		{"smtp://mail.example.com:587", "mail.example.com", "smtp"},
		{"mail.internal:143", "", "auto"},
		{"https://user:secret@example.com/path?token=abc", "", ""},
		{"//missing-scheme.com", "", ""},
		{"ftp://unsupported.example.com", "", ""},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1], s[2])
	}

	f.Fuzz(func(t *testing.T, raw, sni, startTLS string) {
		tgt, err := ParseWithStartTLS(raw, sni, startTLS)
		if err != nil {
			return
		}
		if tgt.Host == "" || tgt.Port == "" || tgt.Scheme == "" || tgt.RawURL == nil {
			t.Fatalf("ParseWithStartTLS(%q, %q, %q) returned incomplete Target: %+v", raw, sni, startTLS, tgt)
		}
	})
}

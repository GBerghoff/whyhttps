package diag

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveAndLoadSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")

	rep := &Report{
		SchemaVersion: SchemaVersion,
		Target: TargetSummary{
			Raw:    "https://api.example.com",
			URL:    "https://api.example.com",
			Scheme: "https",
			Host:   "api.example.com",
			Port:   "443",
		},
		TimingsMs: TimingsMs{DNS: 2.0, TCP: 5.0, TLS: 10.0, Total: 40.0},
		Stages: Stages{
			HTTP3: &HTTP3Stage{
				Status:     StatusOK,
				Enabled:    true,
				ALPN:       "h3",
				StatusCode: 200,
			},
		},
	}
	Synthesize(rep)

	if err := SaveJSON(path, rep); err != nil {
		t.Fatalf("SaveJSON: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("file mode = %#o, want 0600", mode)
		}
	}

	loaded, isSnap, err := LoadSnapshot(path)
	if err != nil || !isSnap || loaded == nil {
		t.Fatalf("LoadSnapshot = (%v, %v, %v)", loaded, isSnap, err)
	}
	if loaded.Target.URL != rep.Target.URL || loaded.ExitCode != ExitOK {
		t.Fatalf("loaded report mismatch: %+v", loaded)
	}
	if loaded.Stages.HTTP3 == nil || loaded.Stages.HTTP3.ALPN != "h3" {
		t.Fatalf("expected HTTP3 stage preserved in snapshot, got %+v", loaded.Stages.HTTP3)
	}

	// Non-existent .json file returns explicit error instead of falling through to DNS.
	_, isMissing, err := LoadSnapshot(filepath.Join(dir, "missing.json"))
	if !isMissing || err == nil {
		t.Fatalf("expected missing snapshot error, got isSnap=%v err=%v", isMissing, err)
	}

	// Domain name does not trigger snapshot loading.
	_, isSnapHost, err := LoadSnapshot("api.example.com")
	if isSnapHost || err != nil {
		t.Fatalf("expected domain not to load as snapshot, got isSnap=%v err=%v", isSnapHost, err)
	}
}

func TestCompareIncludesHTTP3Row(t *testing.T) {
	p := &Report{
		Target: TargetSummary{Raw: "a"},
		Stages: Stages{
			TLS:   &TLSStage{Version: "TLS 1.3", ALPN: "h2", Verified: true},
			HTTP:  &HTTPStage{StatusCode: 200, Protocol: "HTTP/2.0"},
			HTTP3: &HTTP3Stage{Enabled: true, Status: StatusOK, ALPN: "h3", StatusCode: 200},
		},
	}
	Synthesize(p)
	s := &Report{
		Target: TargetSummary{Raw: "b"},
		Stages: Stages{
			TLS:   &TLSStage{Version: "TLS 1.3", ALPN: "h2", Verified: true},
			HTTP:  &HTTPStage{StatusCode: 200, Protocol: "HTTP/2.0"},
			HTTP3: &HTTP3Stage{Enabled: true, Status: StatusFail, ErrorKind: "http3_udp_blocked"},
		},
	}
	Synthesize(s)

	cmp := Compare(p, s)
	found := false
	for _, d := range cmp.Differences {
		if d.Field == "HTTP/3" {
			found = true
			if !d.Changed {
				t.Fatalf("expected HTTP/3 row Changed=true: %+v", d)
			}
		}
	}
	if !found {
		t.Fatalf("expected HTTP/3 diff row in CompareReport")
	}
}

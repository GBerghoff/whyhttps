package diag

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// SaveJSON writes v as deterministic indented JSON with restricted 0600 file permissions.
func SaveJSON(path string, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode JSON snapshot: %w", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		return fmt.Errorf("write JSON snapshot %q: %w", path, err)
	}
	return nil
}

// LoadSnapshot checks if targetArg refers to a saved whyhttps JSON report file on disk.
// Returns (report, true, nil) when loaded, (nil, false, nil) when targetArg should be
// treated as a network target, or (nil, true, err) for a missing .json file or invalid snapshot.
func LoadSnapshot(targetArg string) (*Report, bool, error) {
	trimmed := strings.TrimSpace(targetArg)
	if trimmed == "" || strings.Contains(trimmed, "://") {
		return nil, false, nil
	}

	info, err := os.Stat(trimmed)
	if err != nil {
		if os.IsNotExist(err) && looksLikeJSONFile(trimmed) {
			return nil, true, fmt.Errorf("snapshot file %q not found: %w", trimmed, err)
		}
		return nil, false, nil
	}
	if info.IsDir() {
		return nil, false, nil
	}

	data, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, true, fmt.Errorf("failed reading snapshot %q: %w", trimmed, err)
	}

	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, true, fmt.Errorf("invalid JSON snapshot %q: %w", trimmed, err)
	}
	if rep.SchemaVersion == "" && rep.Verdict == "" && rep.Target.Raw == "" && rep.Target.URL == "" {
		return nil, true, fmt.Errorf("file %q does not contain a whyhttps diagnostic report", trimmed)
	}
	if rep.Warnings == nil {
		rep.Warnings = []Warning{}
	}
	return &rep, true, nil
}

func looksLikeJSONFile(path string) bool {
	return strings.HasSuffix(strings.ToLower(path), ".json")
}

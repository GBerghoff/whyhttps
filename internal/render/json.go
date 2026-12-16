package render

import (
	"bytes"
	"encoding/json"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

// JSON encodes v with deterministic 2-space indentation and HTML escaping disabled.
func JSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// RenderJSON encodes a diagnostic report into JSON bytes.
func RenderJSON(r *diag.Report) ([]byte, error) {
	return JSON(r)
}

// RenderCompareJSON encodes a comparison report into JSON bytes.
func RenderCompareJSON(cmp *diag.CompareReport) ([]byte, error) {
	return JSON(cmp)
}

// RenderBatchJSON encodes batch results as a deterministic JSON array.
func RenderBatchJSON(batch *diag.BatchReport) ([]byte, error) {
	if batch == nil || batch.Results == nil {
		return JSON([]*diag.Report{})
	}
	return JSON(batch.Results)
}

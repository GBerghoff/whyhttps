package diag

// BatchReport aggregates multiple target diagnostic reports.
type BatchReport struct {
	SchemaVersion string    `json:"schema_version"`
	ExitCode      int       `json:"exit_code"`
	Total         int       `json:"total"`
	OK            int       `json:"ok"`
	Warn          int       `json:"warn"`
	Fail          int       `json:"fail"`
	Results       []*Report `json:"results"`
}

// NewBatchReport computes summary counts and highest severity exit code across results.
func NewBatchReport(results []*Report) *BatchReport {
	if results == nil {
		results = []*Report{}
	}
	b := &BatchReport{
		SchemaVersion: SchemaVersion,
		Total:         len(results),
		Results:       results,
	}
	for _, r := range results {
		if r == nil {
			continue
		}
		if r.ExitCode > b.ExitCode {
			b.ExitCode = r.ExitCode
		}
		switch r.Verdict {
		case VerdictOK:
			b.OK++
		case VerdictWarn:
			b.Warn++
		default:
			b.Fail++
		}
	}
	return b
}

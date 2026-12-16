package probe

import (
	"context"
	"sync"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

const defaultBatchConcurrency = 5

// RunBatch probes multiple targets with bounded concurrency while preserving input order.
func RunBatch(ctx context.Context, targets []string, opts Options, concurrency int) *diag.BatchReport {
	if concurrency <= 0 {
		concurrency = defaultBatchConcurrency
	}
	if len(targets) == 0 {
		return diag.NewBatchReport(nil)
	}
	if concurrency > len(targets) {
		concurrency = len(targets)
	}

	results := make([]*diag.Report, len(targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, raw := range targets {
		wg.Add(1)
		go func(idx int, targetStr string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = Run(ctx, targetStr, opts)
		}(i, raw)
	}

	wg.Wait()
	return diag.NewBatchReport(results)
}

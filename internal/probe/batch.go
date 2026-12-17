package probe

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/GBerghoff/whyhttps/internal/diag"
)

const defaultBatchConcurrency = 5

// RunBatch probes multiple targets using a fixed worker pool while preserving input order.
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
	var cursor atomic.Int64
	var wg sync.WaitGroup

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				idx := int(cursor.Add(1) - 1)
				if idx >= len(targets) {
					return
				}
				results[idx] = Run(ctx, targets[idx], opts)
			}
		}()
	}

	wg.Wait()
	return diag.NewBatchReport(results)
}

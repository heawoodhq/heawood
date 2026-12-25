package collect

import (
	"cmp"
	"context"
	"slices"
	"sync"

	"github.com/heawoodhq/heawood/pkg/cloud"
)

// perRegion runs read for each region, a few at a time. The results are in the
// order of the regions. The error is non-nil only if ctx is done. The caller
// has to have called expect.
func perRegion[T any](ctx context.Context, c *Collector, regions []string, read func(region string, lim *limitations) T) ([]T, []cloud.Limitation, error) {
	limit := c.Concurrency
	if limit <= 0 {
		limit = 4
	}
	var (
		wg    sync.WaitGroup
		slots = make(chan struct{}, limit)
		parts = make([]T, len(regions))
		lim   limitations
	)
	for i, region := range regions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			defer c.reading(region)()
			parts[i] = read(region, &lim)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	slices.SortFunc(lim.list, func(a, b cloud.Limitation) int {
		return cmp.Or(cmp.Compare(a.Region, b.Region), cmp.Compare(a.Operation, b.Operation))
	})
	return parts, lim.list, nil
}

// reader runs reads at the same time, recording the ones that fail.
type reader struct {
	region string
	lim    *limitations
	wg     sync.WaitGroup
}

func (r *reader) read(operation string, f func() error) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		if err := f(); err != nil {
			r.lim.add(r.region, operation, err)
		}
	}()
}

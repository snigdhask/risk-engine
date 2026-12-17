package enrich

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
)

type Pipeline struct {
	enrichers []Enricher
}

func NewPipeline(enrichers ...Enricher) *Pipeline {
	return &Pipeline{enrichers: enrichers}
}

func (p *Pipeline) Run(ctx context.Context, ec *EventContext) error {
	if ec.Signals == nil {
		ec.Signals = make(map[string]any)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	errs := make([]error, 0)

	for _, e := range p.enrichers {
		wg.Add(1)
		go func(enricher Enricher) {
			defer wg.Done()
			if err := enricher.Enrich(ctx, ec); err != nil {
				slog.Warn("enricher failed",
					"enricher", enricher.Name(),
					"error", err,
				)
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", enricher.Name(), err))
				mu.Unlock()
			}
		}(e)
	}

	wg.Wait()

	if len(errs) > 0 {
		slog.Warn("enrichment completed with errors", "error_count", len(errs))
	}

	return nil
}

package api

import (
	"github.com/go-chi/chi/v5"
	chiMiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/snigdhask/risk-engine/internal/api/handlers"
	"github.com/snigdhask/risk-engine/internal/api/middleware"
	"github.com/snigdhask/risk-engine/internal/auth"
	"github.com/snigdhask/risk-engine/internal/config"
	"github.com/snigdhask/risk-engine/internal/enrich"
	"github.com/snigdhask/risk-engine/internal/scoring"
)

func NewRouter(pool *pgxpool.Pool, cfg *config.Config) *chi.Mux {
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(middleware.Logger)
	r.Use(chiMiddleware.Recoverer)
	r.Use(chiMiddleware.RealIP)

	health := handlers.NewHealthHandler(pool)
	r.Get("/healthz", health.Liveness)
	r.Get("/readyz", health.Readiness)
	r.Handle("/metrics", promhttp.Handler())

	authMw := auth.NewMiddleware(pool, cfg.Auth.KeyPepper)

	geoProvider := enrich.NewNoopGeoProvider()
	pipeline := enrich.NewPipeline(
		enrich.NewGeoEnricher(geoProvider),
		enrich.NewUAEnricher(),
		enrich.NewDeviceEnricher(pool),
		enrich.NewSignalDeriver(pool, []string{}),
	)
	scorer := scoring.NewWeightedScorer()

	eventsHandler := handlers.NewEventsHandler(pool)
	evaluateHandler := handlers.NewEvaluateHandler(pool, pipeline, scorer, []string{})

	r.Route("/v1", func(r chi.Router) {
		r.Use(authMw.Authenticate)
		r.Post("/events", eventsHandler.Ingest)
		r.Post("/risk/evaluate", evaluateHandler.Evaluate)
		r.Get("/decisions/{id}", evaluateHandler.GetDecision)
	})

	return r
}

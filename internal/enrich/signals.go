package enrich

import (
	"context"
	"log/slog"
	"math"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type SignalDeriver struct {
	pool              *pgxpool.Pool
	highRiskCountries map[string]bool
}

func NewSignalDeriver(pool *pgxpool.Pool, highRiskCountries []string) *SignalDeriver {
	m := make(map[string]bool, len(highRiskCountries))
	for _, c := range highRiskCountries {
		m[c] = true
	}
	return &SignalDeriver{pool: pool, highRiskCountries: m}
}

func (s *SignalDeriver) Name() string { return "signals" }

func (s *SignalDeriver) Enrich(ctx context.Context, ec *EventContext) error {
	s.deriveNewCountry(ctx, ec)
	s.deriveNewIP(ctx, ec)
	s.deriveImpossibleTravel(ctx, ec)
	s.deriveLoginVelocity(ctx, ec)
	s.deriveFailedLoginStreak(ctx, ec)
	s.deriveOddHour(ec)
	s.deriveHighRiskGeo(ec)
	return nil
}

func (s *SignalDeriver) deriveNewCountry(ctx context.Context, ec *EventContext) {
	country, _ := ec.Signals["geo_country"].(string)
	if country == "" || country == "XX" {
		ec.Signals["new_country"] = false
		return
	}

	var count int64
	err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM events e
		 JOIN signals sg ON sg.event_id = e.id
		 WHERE e.tenant_id = $1 AND e.user_id = $2
		   AND sg.name = 'geo_country' AND sg.value = $3
		   AND e.occurred_at < $4`,
		ec.TenantID, ec.UserID, `"`+country+`"`, ec.OccurredAt,
	).Scan(&count)
	if err != nil {
		slog.Debug("new_country check failed", "error", err)
		ec.Signals["new_country"] = false
		return
	}
	ec.Signals["new_country"] = count == 0
}

func (s *SignalDeriver) deriveNewIP(ctx context.Context, ec *EventContext) {
	if !ec.IP.IsValid() {
		ec.Signals["new_ip"] = false
		return
	}

	var count int64
	err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM events
		 WHERE tenant_id = $1 AND user_id = $2
		   AND ip_address = $3
		   AND occurred_at < $4`,
		ec.TenantID, ec.UserID, ec.IP.String(), ec.OccurredAt,
	).Scan(&count)
	if err != nil {
		slog.Debug("new_ip check failed", "error", err)
		ec.Signals["new_ip"] = false
		return
	}
	ec.Signals["new_ip"] = count == 0
}

func (s *SignalDeriver) deriveImpossibleTravel(ctx context.Context, ec *EventContext) {
	lat, latOK := ec.Signals["geo_lat"].(float64)
	lon, lonOK := ec.Signals["geo_lon"].(float64)
	if !latOK || !lonOK || (lat == 0 && lon == 0) {
		ec.Signals["impossible_travel"] = false
		return
	}

	var prevLat, prevLon float64
	var prevTime time.Time
	err := s.pool.QueryRow(ctx,
		`SELECT sg_lat.value::float, sg_lon.value::float, e.occurred_at
		 FROM events e
		 JOIN signals sg_lat ON sg_lat.event_id = e.id AND sg_lat.name = 'geo_lat'
		 JOIN signals sg_lon ON sg_lon.event_id = e.id AND sg_lon.name = 'geo_lon'
		 WHERE e.tenant_id = $1 AND e.user_id = $2 AND e.occurred_at < $3
		 ORDER BY e.occurred_at DESC
		 LIMIT 1`,
		ec.TenantID, ec.UserID, ec.OccurredAt,
	).Scan(&prevLat, &prevLon, &prevTime)

	if err != nil {
		ec.Signals["impossible_travel"] = false
		return
	}

	distKm := haversine(prevLat, prevLon, lat, lon)
	hours := ec.OccurredAt.Sub(prevTime).Hours()
	if hours <= 0 {
		ec.Signals["impossible_travel"] = distKm > 100
		return
	}

	speedKmH := distKm / hours
	ec.Signals["impossible_travel"] = speedKmH > 900
}

func (s *SignalDeriver) deriveLoginVelocity(ctx context.Context, ec *EventContext) {
	window := time.Now().Add(-1 * time.Hour)
	var count int64
	err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM events
		 WHERE tenant_id = $1 AND user_id = $2
		   AND event_type IN ('login', 'login_attempt', 'authentication')
		   AND occurred_at > $3`,
		ec.TenantID, ec.UserID, window,
	).Scan(&count)
	if err != nil {
		ec.Signals["login_velocity"] = int64(0)
		return
	}
	ec.Signals["login_velocity"] = count
}

func (s *SignalDeriver) deriveFailedLoginStreak(ctx context.Context, ec *EventContext) {
	var streak int64
	err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM (
			SELECT event_type FROM events
			WHERE tenant_id = $1 AND user_id = $2
			  AND event_type IN ('login', 'login_failed', 'login_attempt')
			ORDER BY occurred_at DESC
			LIMIT 20
		 ) sub WHERE sub.event_type = 'login_failed'`,
		ec.TenantID, ec.UserID,
	).Scan(&streak)
	if err != nil {
		ec.Signals["failed_login_streak"] = int64(0)
		return
	}
	ec.Signals["failed_login_streak"] = streak
}

func (s *SignalDeriver) deriveOddHour(ec *EventContext) {
	hour := ec.OccurredAt.Hour()
	ec.Signals["odd_hour"] = hour < 6 || hour >= 23
}

func (s *SignalDeriver) deriveHighRiskGeo(ec *EventContext) {
	country, _ := ec.Signals["geo_country"].(string)
	ec.Signals["high_risk_geo"] = s.highRiskCountries[country]
}

func haversine(lat1, lon1, lat2, lon2 float64) float64 {
	const R = 6371.0
	dLat := (lat2 - lat1) * math.Pi / 180
	dLon := (lon2 - lon1) * math.Pi / 180
	lat1r := lat1 * math.Pi / 180
	lat2r := lat2 * math.Pi / 180

	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(lat1r)*math.Cos(lat2r)*math.Sin(dLon/2)*math.Sin(dLon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	return R * c
}

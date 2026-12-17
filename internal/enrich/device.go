package enrich

import (
	"context"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"
)

type DeviceEnricher struct {
	pool *pgxpool.Pool
}

func NewDeviceEnricher(pool *pgxpool.Pool) *DeviceEnricher {
	return &DeviceEnricher{pool: pool}
}

func (d *DeviceEnricher) Name() string { return "device" }

func (d *DeviceEnricher) Enrich(ctx context.Context, ec *EventContext) error {
	if ec.DeviceID == "" {
		ec.Signals["new_device"] = false
		return nil
	}

	var trustLevel string
	var userConfirmed bool
	err := d.pool.QueryRow(ctx,
		`SELECT trust_level, user_confirmed FROM devices
		 WHERE tenant_id = $1 AND device_id = $2`,
		ec.TenantID, ec.DeviceID,
	).Scan(&trustLevel, &userConfirmed)

	if err != nil {
		slog.Debug("device not found, treating as new", "device_id", ec.DeviceID)
		ec.Signals["new_device"] = true
		ec.Signals["device_trust"] = "unknown"
		ec.Signals["device_confirmed"] = false
		return nil
	}

	ec.Signals["new_device"] = false
	ec.Signals["device_trust"] = trustLevel
	ec.Signals["device_confirmed"] = userConfirmed
	return nil
}

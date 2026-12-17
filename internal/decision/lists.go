package decision

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type DBListChecker struct {
	pool *pgxpool.Pool
}

func NewDBListChecker(pool *pgxpool.Pool) *DBListChecker {
	return &DBListChecker{pool: pool}
}

func (c *DBListChecker) CheckAllowList(ctx context.Context, tenantID uuid.UUID, ip, deviceID, userID string) (bool, error) {
	return c.checkAny(ctx, tenantID, "allow", ip, deviceID, userID)
}

func (c *DBListChecker) CheckBlockList(ctx context.Context, tenantID uuid.UUID, ip, deviceID, userID string) (bool, string, error) {
	for _, check := range []struct {
		entityType string
		value      string
	}{
		{"ip", ip},
		{"device", deviceID},
		{"user", userID},
	} {
		if check.value == "" {
			continue
		}
		var reason string
		err := c.pool.QueryRow(ctx,
			`SELECT reason FROM lists
			 WHERE tenant_id = $1 AND list_type = 'block' AND entity_type = $2 AND value = $3
			   AND enabled = true
			   AND (expires_at IS NULL OR expires_at > now())
			 LIMIT 1`,
			tenantID, check.entityType, check.value,
		).Scan(&reason)
		if err == nil {
			return true, reason, nil
		}
		if err != pgx.ErrNoRows {
			return false, "", err
		}
	}
	return false, "", nil
}

func (c *DBListChecker) checkAny(ctx context.Context, tenantID uuid.UUID, listType, ip, deviceID, userID string) (bool, error) {
	for _, check := range []struct {
		entityType string
		value      string
	}{
		{"ip", ip},
		{"device", deviceID},
		{"user", userID},
	} {
		if check.value == "" {
			continue
		}
		var id uuid.UUID
		err := c.pool.QueryRow(ctx,
			`SELECT id FROM lists
			 WHERE tenant_id = $1 AND list_type = $2 AND entity_type = $3 AND value = $4
			   AND enabled = true
			   AND (expires_at IS NULL OR expires_at > now())
			 LIMIT 1`,
			tenantID, listType, check.entityType, check.value,
		).Scan(&id)
		if err == nil {
			return true, nil
		}
		if err != pgx.ErrNoRows {
			return false, err
		}
	}
	return false, nil
}

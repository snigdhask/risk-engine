-- name: UpsertDevice :one
INSERT INTO devices (tenant_id, user_id, device_id, fingerprint_hash, metadata)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (tenant_id, device_id) DO UPDATE SET
    user_id = COALESCE(EXCLUDED.user_id, devices.user_id),
    last_seen = now(),
    updated_at = now()
RETURNING *;

-- name: GetDeviceByDeviceID :one
SELECT * FROM devices WHERE tenant_id = $1 AND device_id = $2;

-- name: UpdateDeviceTrust :exec
UPDATE devices SET trust_level = $3, user_confirmed = $4, updated_at = now()
WHERE tenant_id = $1 AND id = $2;

-- name: GetActivePolicy :one
SELECT * FROM policies
WHERE tenant_id = $1 AND active = true
ORDER BY version DESC
LIMIT 1;

-- name: CreatePolicy :one
INSERT INTO policies (tenant_id, version, thresholds, overrides, active)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: DeactivatePolicies :exec
UPDATE policies SET active = false, updated_at = now()
WHERE tenant_id = $1;

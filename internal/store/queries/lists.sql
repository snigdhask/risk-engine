-- name: CheckList :one
SELECT * FROM lists
WHERE tenant_id = $1 AND list_type = $2 AND entity_type = $3 AND value = $4
AND enabled = true
AND (expires_at IS NULL OR expires_at > now())
LIMIT 1;

-- name: CreateListEntry :one
INSERT INTO lists (tenant_id, list_type, entity_type, value, reason, expires_at)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

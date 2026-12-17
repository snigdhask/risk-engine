-- name: GetAPIKeyByHash :one
SELECT * FROM api_keys
WHERE key_hash = $1 AND enabled = true
AND (expires_at IS NULL OR expires_at > now());

-- name: CreateAPIKey :one
INSERT INTO api_keys (tenant_id, key_hash, label, scopes)
VALUES ($1, $2, $3, $4)
RETURNING *;

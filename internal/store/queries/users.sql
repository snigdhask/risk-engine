-- name: UpsertUser :one
INSERT INTO users (tenant_id, external_user_id, metadata)
VALUES ($1, $2, $3)
ON CONFLICT (tenant_id, external_user_id) DO UPDATE SET
    metadata = EXCLUDED.metadata,
    updated_at = now()
RETURNING *;

-- name: GetUserByExternalID :one
SELECT * FROM users WHERE tenant_id = $1 AND external_user_id = $2;

-- name: GetUserByID :one
SELECT * FROM users WHERE id = $1 AND tenant_id = $2;

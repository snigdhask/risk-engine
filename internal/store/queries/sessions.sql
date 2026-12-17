-- name: UpsertSession :one
INSERT INTO sessions (tenant_id, user_id, external_session_id, ip_address, user_agent, metadata)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (tenant_id, external_session_id) DO UPDATE SET
    last_activity_at = now(),
    ip_address = COALESCE(EXCLUDED.ip_address, sessions.ip_address),
    user_agent = COALESCE(EXCLUDED.user_agent, sessions.user_agent)
RETURNING *;

-- name: GetSessionByExternalID :one
SELECT * FROM sessions WHERE tenant_id = $1 AND external_session_id = $2;

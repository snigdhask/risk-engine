-- name: InsertEvent :one
INSERT INTO events (tenant_id, user_id, session_id, device_id, event_type, payload, ip_address, user_agent, occurred_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING *;

-- name: GetEventByID :one
SELECT * FROM events WHERE id = $1 AND tenant_id = $2;

-- name: ListRecentEventsByUser :many
SELECT * FROM events
WHERE tenant_id = $1 AND user_id = $2
ORDER BY occurred_at DESC
LIMIT $3;

-- name: GetLastEventByUserAndType :one
SELECT * FROM events
WHERE tenant_id = $1 AND user_id = $2 AND event_type = $3
ORDER BY occurred_at DESC
LIMIT 1;

-- name: CountRecentEventsByType :one
SELECT COUNT(*) FROM events
WHERE tenant_id = $1 AND user_id = $2 AND event_type = $3
AND occurred_at > $4;

-- name: InsertSignal :one
INSERT INTO signals (event_id, tenant_id, name, value, source)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: ListSignalsByEvent :many
SELECT * FROM signals WHERE event_id = $1 ORDER BY name;

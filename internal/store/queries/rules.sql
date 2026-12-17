-- name: ListEnabledRules :many
SELECT * FROM rules WHERE tenant_id = $1 AND enabled = true ORDER BY created_at;

-- name: GetRuleByID :one
SELECT * FROM rules WHERE id = $1 AND tenant_id = $2;

-- name: CreateRule :one
INSERT INTO rules (tenant_id, name, description, condition, weight, reason_code, mode)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

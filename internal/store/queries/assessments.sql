-- name: InsertAssessment :one
INSERT INTO risk_assessments (tenant_id, event_id, user_id, session_id, risk_score, rule_hits, factors, policy_version)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING *;

-- name: GetAssessmentByID :one
SELECT * FROM risk_assessments WHERE id = $1 AND tenant_id = $2;

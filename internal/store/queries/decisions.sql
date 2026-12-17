-- name: InsertDecision :one
INSERT INTO decisions (tenant_id, assessment_id, decision, reasons, actions, list_hit)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: GetDecisionByID :one
SELECT
    d.id, d.tenant_id, d.assessment_id, d.decision, d.reasons, d.actions, d.list_hit, d.created_at,
    ra.risk_score, ra.rule_hits, ra.factors, ra.policy_version, ra.evaluated_at
FROM decisions d
JOIN risk_assessments ra ON ra.id = d.assessment_id
WHERE d.id = $1 AND d.tenant_id = $2;

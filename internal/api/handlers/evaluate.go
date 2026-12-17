package handlers

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/snigdhask/risk-engine/internal/api/respond"
	"github.com/snigdhask/risk-engine/internal/auth"
	"github.com/snigdhask/risk-engine/internal/decision"
	"github.com/snigdhask/risk-engine/internal/enrich"
	"github.com/snigdhask/risk-engine/internal/rules"
	"github.com/snigdhask/risk-engine/internal/scoring"
)

type EvaluateHandler struct {
	pool              *pgxpool.Pool
	pipeline          *enrich.Pipeline
	scorer            *scoring.WeightedScorer
	highRiskCountries []string
}

func NewEvaluateHandler(pool *pgxpool.Pool, pipeline *enrich.Pipeline, scorer *scoring.WeightedScorer, highRiskCountries []string) *EvaluateHandler {
	return &EvaluateHandler{
		pool:              pool,
		pipeline:          pipeline,
		scorer:            scorer,
		highRiskCountries: highRiskCountries,
	}
}

type EvaluateRequest struct {
	UserID              string         `json:"user_id"`
	SessionID           string         `json:"session_id"`
	EventType           string         `json:"event_type"`
	ResourceSensitivity string         `json:"resource_sensitivity"`
	Context             EvalContext    `json:"context"`
	Attributes          map[string]any `json:"attributes"`
}

type EvalContext struct {
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	DeviceID  string `json:"device_id"`
	Timestamp string `json:"timestamp"`
}

type EvaluateResponse struct {
	DecisionID         uuid.UUID        `json:"decision_id"`
	Decision           string           `json:"decision"`
	RiskScore          int              `json:"risk_score"`
	TrustScore         int              `json:"trust_score"`
	Reasons            []scoring.Reason `json:"reasons"`
	RecommendedActions []string         `json:"recommended_actions"`
	PolicyVersion      int              `json:"policy_version"`
	EvaluatedAt        time.Time        `json:"evaluated_at"`
}

func (h *EvaluateHandler) Evaluate(w http.ResponseWriter, r *http.Request) {
	tenantID, err := auth.TenantIDFromContext(r.Context())
	if err != nil {
		respond.Error(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "missing tenant context")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "failed to read request body")
		return
	}

	var req EvaluateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		respond.Error(w, r, http.StatusBadRequest, "INVALID_JSON", "invalid JSON")
		return
	}

	if req.EventType == "" {
		respond.Error(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "event_type is required")
		return
	}
	if req.UserID == "" {
		respond.Error(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "user_id is required")
		return
	}

	sensitivity := req.ResourceSensitivity
	if sensitivity == "" {
		sensitivity = "medium"
	}

	ctx := r.Context()

	var userID uuid.UUID
	err = h.pool.QueryRow(ctx,
		`INSERT INTO users (tenant_id, external_user_id) VALUES ($1, $2)
		 ON CONFLICT (tenant_id, external_user_id) DO UPDATE SET updated_at = now()
		 RETURNING id`,
		tenantID, req.UserID,
	).Scan(&userID)
	if err != nil {
		slog.Error("failed to upsert user", "error", err)
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to process user")
		return
	}

	var sessionID uuid.UUID
	if req.SessionID != "" {
		err = h.pool.QueryRow(ctx,
			`INSERT INTO sessions (tenant_id, user_id, external_session_id, ip_address, user_agent)
			 VALUES ($1, $2, $3, $4, $5)
			 ON CONFLICT (tenant_id, external_session_id) DO UPDATE SET last_activity_at = now()
			 RETURNING id`,
			tenantID, userID, req.SessionID, nilIfEmpty(req.Context.IP), nilIfEmpty(req.Context.UserAgent),
		).Scan(&sessionID)
		if err != nil {
			slog.Error("failed to upsert session", "error", err)
		}
	}

	occurredAt := time.Now().UTC()
	if req.Context.Timestamp != "" {
		if t, err := time.Parse(time.RFC3339, req.Context.Timestamp); err == nil {
			occurredAt = t
		}
	}

	ip, _ := netip.ParseAddr(req.Context.IP)

	payload, _ := json.Marshal(req.Attributes)
	var deviceDBID *uuid.UUID
	if req.Context.DeviceID != "" {
		var did uuid.UUID
		err = h.pool.QueryRow(ctx,
			`INSERT INTO devices (tenant_id, user_id, device_id) VALUES ($1, $2, $3)
			 ON CONFLICT (tenant_id, device_id) DO UPDATE SET
			     user_id = COALESCE(EXCLUDED.user_id, devices.user_id),
			     last_seen = now(), updated_at = now()
			 RETURNING id`,
			tenantID, userID, req.Context.DeviceID,
		).Scan(&did)
		if err == nil {
			deviceDBID = &did
		}
	}

	var eventID uuid.UUID
	err = h.pool.QueryRow(ctx,
		`INSERT INTO events (tenant_id, user_id, session_id, device_id, event_type, payload, ip_address, user_agent, occurred_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		 RETURNING id`,
		tenantID, userID, nilUUID(sessionID), deviceDBID, req.EventType, payload,
		nilIfEmpty(req.Context.IP), req.Context.UserAgent, occurredAt,
	).Scan(&eventID)
	if err != nil {
		slog.Error("failed to insert event", "error", err)
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to record event")
		return
	}

	ec := &enrich.EventContext{
		TenantID:   tenantID,
		UserID:     userID,
		SessionID:  sessionID,
		DeviceID:   req.Context.DeviceID,
		EventType:  req.EventType,
		IP:         ip,
		UserAgent:  req.Context.UserAgent,
		OccurredAt: occurredAt,
		Attributes: req.Attributes,
		Signals:    make(map[string]any),
	}

	if err := h.pipeline.Run(ctx, ec); err != nil {
		slog.Warn("enrichment errors", "error", err)
	}

	var dbRules []rules.Rule
	rows, err := h.pool.Query(ctx,
		`SELECT id, tenant_id, name, condition, weight, reason_code, mode, enabled
		 FROM rules WHERE tenant_id = $1 AND enabled = true`,
		tenantID,
	)
	if err != nil {
		slog.Error("failed to load rules", "error", err)
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to load rules")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var rule rules.Rule
		if err := rows.Scan(&rule.ID, &rule.TenantID, &rule.Name, &rule.Condition, &rule.Weight, &rule.ReasonCode, &rule.Mode, &rule.Enabled); err != nil {
			slog.Error("failed to scan rule", "error", err)
			continue
		}
		dbRules = append(dbRules, rule)
	}

	evaluator := rules.NewEvaluator(dbRules)
	hits, err := evaluator.Evaluate(ctx, tenantID, ec.Signals)
	if err != nil {
		slog.Error("rule evaluation failed", "error", err)
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "rule evaluation failed")
		return
	}

	scoreResult := h.scorer.Score(ctx, hits)

	var policyVersion int
	var thresholdsJSON json.RawMessage
	err = h.pool.QueryRow(ctx,
		`SELECT version, thresholds FROM policies
		 WHERE tenant_id = $1 AND active = true
		 ORDER BY version DESC LIMIT 1`,
		tenantID,
	).Scan(&policyVersion, &thresholdsJSON)
	if err != nil {
		if err == pgx.ErrNoRows {
			thresholdsJSON = decision.DefaultThresholds()
			policyVersion = 0
		} else {
			slog.Error("failed to load policy", "error", err)
			respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to load policy")
			return
		}
	}

	listChecker := decision.NewDBListChecker(h.pool)
	resolver, err := decision.NewResolver(thresholdsJSON, policyVersion, listChecker)
	if err != nil {
		slog.Error("failed to create policy resolver", "error", err)
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "policy configuration error")
		return
	}

	policyResult, err := resolver.Resolve(ctx, tenantID, scoreResult.RiskScore, sensitivity, req.Context.IP, req.Context.DeviceID, req.UserID)
	if err != nil {
		slog.Error("policy resolution failed", "error", err)
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "policy resolution failed")
		return
	}

	evaluatedAt := time.Now().UTC()
	hitsJSON, _ := json.Marshal(hits)
	factorsJSON, _ := json.Marshal(ec.Signals)
	reasonsJSON, _ := json.Marshal(scoreResult.Reasons)
	actionsJSON, _ := json.Marshal(policyResult.RecommendedActions)

	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "transaction error")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var assessmentID uuid.UUID
	err = tx.QueryRow(ctx,
		`INSERT INTO risk_assessments (tenant_id, event_id, user_id, session_id, risk_score, rule_hits, factors, policy_version, evaluated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		 RETURNING id`,
		tenantID, eventID, userID, nilUUID(sessionID),
		scoreResult.RiskScore, hitsJSON, factorsJSON, policyVersion, evaluatedAt,
	).Scan(&assessmentID)
	if err != nil {
		slog.Error("failed to insert assessment", "error", err)
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to persist assessment")
		return
	}

	var decisionID uuid.UUID
	err = tx.QueryRow(ctx,
		`INSERT INTO decisions (tenant_id, assessment_id, decision, reasons, actions, list_hit)
		 VALUES ($1, $2, $3, $4, $5, $6)
		 RETURNING id`,
		tenantID, assessmentID, string(policyResult.Decision), reasonsJSON, actionsJSON, nilIfEmpty(policyResult.ListHit),
	).Scan(&decisionID)
	if err != nil {
		slog.Error("failed to insert decision", "error", err)
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to persist decision")
		return
	}

	if err := tx.Commit(ctx); err != nil {
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "transaction commit failed")
		return
	}

	for _, hit := range hits {
		_, _ = h.pool.Exec(ctx,
			`INSERT INTO signals (event_id, tenant_id, name, value, source)
			 VALUES ($1, $2, $3, $4, $5)`,
			eventID, tenantID, hit.ReasonCode, hitsJSON, "rule_engine",
		)
	}

	for k, v := range ec.Signals {
		valJSON, _ := json.Marshal(v)
		_, _ = h.pool.Exec(ctx,
			`INSERT INTO signals (event_id, tenant_id, name, value, source)
			 VALUES ($1, $2, $3, $4, $5)`,
			eventID, tenantID, k, valJSON, "enrichment",
		)
	}

	resp := EvaluateResponse{
		DecisionID:         decisionID,
		Decision:           string(policyResult.Decision),
		RiskScore:          scoreResult.RiskScore,
		TrustScore:         scoreResult.TrustScore,
		Reasons:            scoreResult.Reasons,
		RecommendedActions: policyResult.RecommendedActions,
		PolicyVersion:      policyVersion,
		EvaluatedAt:        evaluatedAt,
	}

	if resp.Reasons == nil {
		resp.Reasons = []scoring.Reason{}
	}
	if resp.RecommendedActions == nil {
		resp.RecommendedActions = []string{}
	}

	respond.JSON(w, http.StatusOK, resp)
}

func (h *EvaluateHandler) GetDecision(w http.ResponseWriter, r *http.Request) {
	tenantID, err := auth.TenantIDFromContext(r.Context())
	if err != nil {
		respond.Error(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "missing tenant context")
		return
	}

	idStr := chi.URLParam(r, "id")
	decisionID, err := uuid.Parse(idStr)
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "INVALID_ID", "invalid decision ID")
		return
	}

	var resp EvaluateResponse
	var reasonsJSON, actionsJSON json.RawMessage
	err = h.pool.QueryRow(r.Context(),
		`SELECT d.id, d.decision, ra.risk_score, ra.rule_hits, ra.policy_version, ra.evaluated_at,
		        d.reasons, d.actions
		 FROM decisions d
		 JOIN risk_assessments ra ON ra.id = d.assessment_id
		 WHERE d.id = $1 AND d.tenant_id = $2`,
		decisionID, tenantID,
	).Scan(
		&resp.DecisionID, &resp.Decision, &resp.RiskScore,
		&json.RawMessage{}, &resp.PolicyVersion, &resp.EvaluatedAt,
		&reasonsJSON, &actionsJSON,
	)
	if err != nil {
		if err == pgx.ErrNoRows {
			respond.Error(w, r, http.StatusNotFound, "NOT_FOUND", "decision not found")
			return
		}
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to retrieve decision")
		return
	}

	resp.TrustScore = 100 - resp.RiskScore
	_ = json.Unmarshal(reasonsJSON, &resp.Reasons)
	_ = json.Unmarshal(actionsJSON, &resp.RecommendedActions)

	if resp.Reasons == nil {
		resp.Reasons = []scoring.Reason{}
	}
	if resp.RecommendedActions == nil {
		resp.RecommendedActions = []string{}
	}

	respond.JSON(w, http.StatusOK, resp)
}

func nilUUID(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}

package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/snigdhask/risk-engine/internal/api/respond"
	"github.com/snigdhask/risk-engine/internal/auth"
)

type EventsHandler struct {
	pool *pgxpool.Pool
}

func NewEventsHandler(pool *pgxpool.Pool) *EventsHandler {
	return &EventsHandler{pool: pool}
}

type IngestEventRequest struct {
	UserID     string         `json:"user_id"`
	SessionID  string         `json:"session_id"`
	DeviceID   string         `json:"device_id"`
	EventType  string         `json:"event_type"`
	Context    EventContext   `json:"context"`
	Attributes map[string]any `json:"attributes"`
}

type EventContext struct {
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	DeviceID  string `json:"device_id"`
	Timestamp string `json:"timestamp"`
}

func (h *EventsHandler) Ingest(w http.ResponseWriter, r *http.Request) {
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

	var events []IngestEventRequest
	if len(body) > 0 && body[0] == '[' {
		if err := json.Unmarshal(body, &events); err != nil {
			respond.Error(w, r, http.StatusBadRequest, "INVALID_JSON", "invalid JSON array")
			return
		}
	} else {
		var single IngestEventRequest
		if err := json.Unmarshal(body, &single); err != nil {
			respond.Error(w, r, http.StatusBadRequest, "INVALID_JSON", "invalid JSON")
			return
		}
		events = []IngestEventRequest{single}
	}

	if len(events) == 0 {
		respond.Error(w, r, http.StatusBadRequest, "EMPTY_BATCH", "no events provided")
		return
	}

	ctx := r.Context()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to begin transaction")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var eventIDs []uuid.UUID
	for _, ev := range events {
		if ev.EventType == "" {
			respond.Error(w, r, http.StatusBadRequest, "VALIDATION_ERROR", "event_type is required")
			return
		}

		ip := ev.Context.IP
		ua := ev.Context.UserAgent
		deviceID := ev.DeviceID
		if deviceID == "" {
			deviceID = ev.Context.DeviceID
		}

		occurredAt := time.Now().UTC()
		if ev.Context.Timestamp != "" {
			if t, err := time.Parse(time.RFC3339, ev.Context.Timestamp); err == nil {
				occurredAt = t
			}
		}

		var userID *uuid.UUID
		if ev.UserID != "" {
			var uid uuid.UUID
			err := tx.QueryRow(ctx,
				`INSERT INTO users (tenant_id, external_user_id) VALUES ($1, $2)
				 ON CONFLICT (tenant_id, external_user_id) DO UPDATE SET updated_at = now()
				 RETURNING id`,
				tenantID, ev.UserID,
			).Scan(&uid)
			if err != nil {
				respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to upsert user")
				return
			}
			userID = &uid
		}

		var deviceDBID *uuid.UUID
		if deviceID != "" {
			var did uuid.UUID
			err := tx.QueryRow(ctx,
				`INSERT INTO devices (tenant_id, user_id, device_id) VALUES ($1, $2, $3)
				 ON CONFLICT (tenant_id, device_id) DO UPDATE SET
				     user_id = COALESCE(EXCLUDED.user_id, devices.user_id),
				     last_seen = now(), updated_at = now()
				 RETURNING id`,
				tenantID, userID, deviceID,
			).Scan(&did)
			if err != nil {
				respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to upsert device")
				return
			}
			deviceDBID = &did
		}

		var sessionDBID *uuid.UUID
		if ev.SessionID != "" {
			var sid uuid.UUID
			err := tx.QueryRow(ctx,
				`INSERT INTO sessions (tenant_id, user_id, external_session_id, ip_address, user_agent) VALUES ($1, $2, $3, $4, $5)
				 ON CONFLICT (tenant_id, external_session_id) DO UPDATE SET
				     last_activity_at = now(),
				     ip_address = COALESCE(EXCLUDED.ip_address, sessions.ip_address),
				     user_agent = COALESCE(EXCLUDED.user_agent, sessions.user_agent)
				 RETURNING id`,
				tenantID, userID, ev.SessionID, nilIfEmpty(ip), nilIfEmpty(ua),
			).Scan(&sid)
			if err != nil {
				respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to upsert session")
				return
			}
			sessionDBID = &sid
		}

		payload, _ := json.Marshal(ev.Attributes)

		var eventID uuid.UUID
		err := tx.QueryRow(ctx,
			`INSERT INTO events (tenant_id, user_id, session_id, device_id, event_type, payload, ip_address, user_agent, occurred_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			 RETURNING id`,
			tenantID, userID, sessionDBID, deviceDBID, ev.EventType, payload, nilIfEmpty(ip), ua, occurredAt,
		).Scan(&eventID)
		if err != nil {
			respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to insert event")
			return
		}

		eventIDs = append(eventIDs, eventID)
	}

	if err := tx.Commit(ctx); err != nil {
		respond.Error(w, r, http.StatusInternalServerError, "INTERNAL", "failed to commit transaction")
		return
	}

	respond.JSON(w, http.StatusAccepted, map[string]any{
		"accepted":  len(eventIDs),
		"event_ids": eventIDs,
	})
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

package auth

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/snigdhask/risk-engine/internal/api/respond"
)

type Middleware struct {
	pool   *pgxpool.Pool
	pepper string
}

func NewMiddleware(pool *pgxpool.Pool, pepper string) *Middleware {
	return &Middleware{pool: pool, pepper: pepper}
}

func (m *Middleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawKey := extractAPIKey(r)
		if rawKey == "" {
			respond.Error(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "missing or invalid API key")
			return
		}

		keyHash := HashAPIKey(rawKey, m.pepper)

		var keyID, tenantID uuid.UUID
		var failMode string
		err := m.pool.QueryRow(r.Context(),
			`SELECT ak.id, ak.tenant_id, t.fail_mode
			 FROM api_keys ak
			 JOIN tenants t ON t.id = ak.tenant_id
			 WHERE ak.key_hash = $1
			   AND ak.enabled = true
			   AND t.enabled = true
			   AND (ak.expires_at IS NULL OR ak.expires_at > now())`,
			keyHash,
		).Scan(&keyID, &tenantID, &failMode)

		if err != nil {
			slog.Debug("auth failed", "error", err)
			respond.Error(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "invalid API key")
			return
		}

		ctx := WithTenant(r.Context(), TenantInfo{
			TenantID: tenantID,
			APIKeyID: keyID,
			FailMode: failMode,
		})
		ctx = context.WithValue(ctx, contextKey("fail_mode"), failMode)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func extractAPIKey(r *http.Request) string {
	if key := r.Header.Get("X-API-Key"); key != "" {
		return key
	}

	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimPrefix(auth, "Bearer ")
	}

	return ""
}

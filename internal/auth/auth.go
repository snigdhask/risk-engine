package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"

	"github.com/google/uuid"
)

type contextKey string

const tenantIDKey contextKey = "tenant_id"
const apiKeyIDKey contextKey = "api_key_id"

type TenantInfo struct {
	TenantID uuid.UUID
	APIKeyID uuid.UUID
	FailMode string
}

func HashAPIKey(raw string, pepper string) string {
	h := sha256.New()
	h.Write([]byte(raw))
	h.Write([]byte(pepper))
	return hex.EncodeToString(h.Sum(nil))
}

func VerifyAPIKeyHash(raw, pepper, storedHash string) bool {
	computed := HashAPIKey(raw, pepper)
	return subtle.ConstantTimeCompare([]byte(computed), []byte(storedHash)) == 1
}

func WithTenant(ctx context.Context, info TenantInfo) context.Context {
	ctx = context.WithValue(ctx, tenantIDKey, info.TenantID)
	ctx = context.WithValue(ctx, apiKeyIDKey, info.APIKeyID)
	return ctx
}

func TenantIDFromContext(ctx context.Context) (uuid.UUID, error) {
	id, ok := ctx.Value(tenantIDKey).(uuid.UUID)
	if !ok {
		return uuid.Nil, fmt.Errorf("tenant ID not found in context")
	}
	return id, nil
}

func FailModeFromContext(ctx context.Context) string {
	// Will be extended once we store fail_mode in context
	return "open"
}

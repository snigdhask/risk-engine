package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/joho/godotenv"
	"github.com/snigdhask/risk-engine/internal/auth"
	"github.com/snigdhask/risk-engine/internal/config"
	"github.com/snigdhask/risk-engine/internal/decision"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	_ = godotenv.Load()

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, cfg.Database.DSN())
	if err != nil {
		return fmt.Errorf("db: %w", err)
	}
	defer pool.Close()

	pepper := cfg.Auth.KeyPepper
	if pepper == "" {
		pepper = "dev-pepper-change-in-production"
	}

	tenantID := uuid.New()
	_, err = pool.Exec(ctx,
		`INSERT INTO tenants (id, name, slug, fail_mode) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name RETURNING id`,
		tenantID, "Demo Corp", "demo", "open",
	)
	if err != nil {
		return fmt.Errorf("tenant: %w", err)
	}
	err = pool.QueryRow(ctx, `SELECT id FROM tenants WHERE slug = 'demo'`).Scan(&tenantID)
	if err != nil {
		return fmt.Errorf("tenant lookup: %w", err)
	}
	fmt.Printf("Tenant ID:  %s\n", tenantID)

	rawKey := generateAPIKey()
	keyHash := auth.HashAPIKey(rawKey, pepper)
	_, err = pool.Exec(ctx,
		`INSERT INTO api_keys (tenant_id, key_hash, label, scopes) VALUES ($1, $2, $3, $4)`,
		tenantID, keyHash, "demo-key", []string{"evaluate", "ingest"},
	)
	if err != nil {
		return fmt.Errorf("api_key: %w", err)
	}
	fmt.Printf("API Key:    %s  (store this — it won't be shown again)\n", rawKey)

	users := []struct{ externalID, label string }{
		{"u_alice", "Alice"},
		{"u_bob", "Bob"},
		{"u_eve", "Eve (attacker)"},
	}
	userIDs := make(map[string]uuid.UUID)
	for _, u := range users {
		var uid uuid.UUID
		err := pool.QueryRow(ctx,
			`INSERT INTO users (tenant_id, external_user_id, metadata) VALUES ($1, $2, $3)
			 ON CONFLICT (tenant_id, external_user_id) DO UPDATE SET updated_at = now()
			 RETURNING id`,
			tenantID, u.externalID, fmt.Sprintf(`{"name":"%s"}`, u.label),
		).Scan(&uid)
		if err != nil {
			return fmt.Errorf("user %s: %w", u.externalID, err)
		}
		userIDs[u.externalID] = uid
		fmt.Printf("User:       %s -> %s\n", u.externalID, uid)
	}

	devices := []struct {
		userExtID, deviceID, trust string
		confirmed                  bool
	}{
		{"u_alice", "d_alice_laptop", "trusted", true},
		{"u_alice", "d_alice_phone", "high", true},
		{"u_bob", "d_bob_desktop", "medium", false},
	}
	for _, d := range devices {
		uid := userIDs[d.userExtID]
		_, err := pool.Exec(ctx,
			`INSERT INTO devices (tenant_id, user_id, device_id, trust_level, user_confirmed)
			 VALUES ($1, $2, $3, $4, $5)
			 ON CONFLICT (tenant_id, device_id) DO UPDATE SET
			     trust_level = EXCLUDED.trust_level,
			     user_confirmed = EXCLUDED.user_confirmed,
			     updated_at = now()`,
			tenantID, uid, d.deviceID, d.trust, d.confirmed,
		)
		if err != nil {
			return fmt.Errorf("device %s: %w", d.deviceID, err)
		}
		fmt.Printf("Device:     %s (%s, trust=%s)\n", d.deviceID, d.userExtID, d.trust)
	}

	seedRules := []struct {
		name, reasonCode string
		weight           int
		condition        any
	}{
		{"New Device", "NEW_DEVICE", 25,
			map[string]any{"signal": "new_device", "op": "eq", "value": true}},
		{"New Country", "NEW_COUNTRY", 20,
			map[string]any{"signal": "new_country", "op": "eq", "value": true}},
		{"New Device + New Country", "NEW_DEVICE_NEW_COUNTRY", 35,
			map[string]any{"all": []any{
				map[string]any{"signal": "new_device", "op": "eq", "value": true},
				map[string]any{"signal": "new_country", "op": "eq", "value": true},
			}}},
		{"Impossible Travel", "IMPOSSIBLE_TRAVEL", 45,
			map[string]any{"signal": "impossible_travel", "op": "eq", "value": true}},
		{"Failed Login Streak", "FAILED_LOGIN_STREAK", 30,
			map[string]any{"signal": "failed_login_streak", "op": "gte", "value": 3}},
		{"Odd Hour", "ODD_HOUR", 10,
			map[string]any{"signal": "odd_hour", "op": "eq", "value": true}},
		{"VPN or Tor", "VPN_OR_TOR", 15,
			map[string]any{"signal": "vpn_or_tor", "op": "eq", "value": true}},
		{"High Risk Geo", "HIGH_RISK_GEO", 20,
			map[string]any{"signal": "high_risk_geo", "op": "eq", "value": true}},
		{"Known Trusted Device", "KNOWN_TRUSTED_DEVICE", -15,
			map[string]any{"all": []any{
				map[string]any{"signal": "new_device", "op": "eq", "value": false},
				map[string]any{"signal": "device_trust", "op": "in", "value": []any{"trusted", "high"}},
			}}},
	}
	for _, r := range seedRules {
		condJSON, _ := json.Marshal(r.condition)
		_, err := pool.Exec(ctx,
			`INSERT INTO rules (tenant_id, name, condition, weight, reason_code, mode)
			 VALUES ($1, $2, $3, $4, $5, 'enforce')
			 ON CONFLICT (tenant_id, reason_code) DO UPDATE SET
			     condition = EXCLUDED.condition,
			     weight = EXCLUDED.weight,
			     updated_at = now()`,
			tenantID, r.name, condJSON, r.weight, r.reasonCode,
		)
		if err != nil {
			return fmt.Errorf("rule %s: %w", r.reasonCode, err)
		}
		fmt.Printf("Rule:       %s (weight=%+d)\n", r.reasonCode, r.weight)
	}

	_, err = pool.Exec(ctx,
		`UPDATE policies SET active = false WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return fmt.Errorf("deactivate policies: %w", err)
	}

	thresholds := decision.DefaultThresholds()
	_, err = pool.Exec(ctx,
		`INSERT INTO policies (tenant_id, version, thresholds, overrides, active)
		 VALUES ($1, 1, $2, '{}', true)`,
		tenantID, thresholds,
	)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	fmt.Println("Policy:     v1 (default thresholds) active")

	fmt.Println("\n--- Seed complete ---")
	fmt.Println("\nExample evaluate call:")
	fmt.Printf(`curl -s -X POST http://localhost:8080/v1/risk/evaluate \
  -H "Authorization: Bearer %s" \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "u_alice",
    "session_id": "s_123",
    "event_type": "fund_transfer",
    "resource_sensitivity": "high",
    "context": {
      "ip": "203.0.113.42",
      "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
      "device_id": "d_alice_laptop",
      "timestamp": "%s"
    },
    "attributes": {"amount": 4500, "currency": "INR"}
  }' | python -m json.tool
`, rawKey, "2026-12-17T10:30:00Z")

	return nil
}

func generateAPIKey() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("generating api key: %v", err)
	}
	return "asre_" + hex.EncodeToString(b)
}

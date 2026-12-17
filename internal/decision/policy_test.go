package decision

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockListChecker struct {
	allowHit bool
	blockHit bool
	reason   string
}

func (m *mockListChecker) CheckAllowList(ctx context.Context, tenantID uuid.UUID, ip, deviceID, userID string) (bool, error) {
	return m.allowHit, nil
}

func (m *mockListChecker) CheckBlockList(ctx context.Context, tenantID uuid.UUID, ip, deviceID, userID string) (bool, string, error) {
	return m.blockHit, m.reason, nil
}

func TestResolver_DefaultThresholds(t *testing.T) {
	resolver, err := NewResolver(DefaultThresholds(), 1, &mockListChecker{})
	require.NoError(t, err)
	ctx := context.Background()
	tenantID := uuid.New()

	tests := []struct {
		name        string
		score       int
		sensitivity string
		expected    Decision
	}{
		// Low sensitivity: step_up=60, restrict=80, deny=90
		{"low/allow", 20, "low", Allow},
		{"low/still_allow", 59, "low", Allow},
		{"low/step_up", 60, "low", StepUp},
		{"low/restrict", 80, "low", Restrict},
		{"low/deny", 90, "low", Deny},

		// Medium sensitivity: step_up=40, restrict=65, deny=85
		{"medium/allow", 30, "medium", Allow},
		{"medium/step_up", 40, "medium", StepUp},
		{"medium/restrict", 65, "medium", Restrict},
		{"medium/deny", 85, "medium", Deny},

		// High sensitivity: step_up=30, restrict=60, deny=80
		{"high/allow", 20, "high", Allow},
		{"high/step_up", 30, "high", StepUp},
		{"high/restrict", 60, "high", Restrict},
		{"high/deny", 80, "high", Deny},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := resolver.Resolve(ctx, tenantID, tt.score, tt.sensitivity, "", "", "")
			require.NoError(t, err)
			assert.Equal(t, tt.expected, result.Decision)
		})
	}
}

func TestResolver_AllowListShortCircuit(t *testing.T) {
	resolver, err := NewResolver(DefaultThresholds(), 1, &mockListChecker{allowHit: true})
	require.NoError(t, err)

	result, err := resolver.Resolve(context.Background(), uuid.New(), 100, "high", "1.2.3.4", "", "")
	require.NoError(t, err)
	assert.Equal(t, Allow, result.Decision)
	assert.Equal(t, "allow", result.ListHit)
}

func TestResolver_BlockListShortCircuit(t *testing.T) {
	resolver, err := NewResolver(DefaultThresholds(), 1, &mockListChecker{blockHit: true, reason: "known attacker"})
	require.NoError(t, err)

	result, err := resolver.Resolve(context.Background(), uuid.New(), 0, "low", "1.2.3.4", "", "")
	require.NoError(t, err)
	assert.Equal(t, Deny, result.Decision)
	assert.Equal(t, "block:known attacker", result.ListHit)
}

func TestResolver_RecommendedActions(t *testing.T) {
	resolver, err := NewResolver(DefaultThresholds(), 1, &mockListChecker{})
	require.NoError(t, err)

	tests := []struct {
		decision Decision
		score    int
		sens     string
		actions  []string
	}{
		{Allow, 10, "low", nil},
		{StepUp, 60, "low", []string{"require_mfa"}},
		{Restrict, 80, "low", []string{"require_mfa", "limit_permissions"}},
		{Deny, 90, "low", []string{"block_access", "notify_security"}},
	}

	for _, tt := range tests {
		t.Run(string(tt.decision), func(t *testing.T) {
			result, err := resolver.Resolve(context.Background(), uuid.New(), tt.score, tt.sens, "", "", "")
			require.NoError(t, err)
			assert.Equal(t, tt.decision, result.Decision)
			assert.Equal(t, tt.actions, result.RecommendedActions)
		})
	}
}

func TestDefaultThresholds_ValidJSON(t *testing.T) {
	raw := DefaultThresholds()
	var th Thresholds
	err := json.Unmarshal(raw, &th)
	require.NoError(t, err)
	assert.Greater(t, th.Low.StepUp, 0)
	assert.Greater(t, th.Low.Deny, th.Low.Restrict)
	assert.Greater(t, th.Low.Restrict, th.Low.StepUp)
}

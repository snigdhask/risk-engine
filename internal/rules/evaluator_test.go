package rules

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEvalCondition_Eq(t *testing.T) {
	tests := []struct {
		name     string
		cond     Condition
		signals  map[string]any
		expected bool
	}{
		{
			name:     "eq true matches true",
			cond:     Condition{Signal: "new_device", Op: "eq", Value: true},
			signals:  map[string]any{"new_device": true},
			expected: true,
		},
		{
			name:     "eq true vs false",
			cond:     Condition{Signal: "new_device", Op: "eq", Value: true},
			signals:  map[string]any{"new_device": false},
			expected: false,
		},
		{
			name:     "eq string match",
			cond:     Condition{Signal: "geo_country", Op: "eq", Value: "US"},
			signals:  map[string]any{"geo_country": "US"},
			expected: true,
		},
		{
			name:     "eq missing signal",
			cond:     Condition{Signal: "missing", Op: "eq", Value: true},
			signals:  map[string]any{},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, evalCondition(tt.cond, tt.signals))
		})
	}
}

func TestEvalCondition_Neq(t *testing.T) {
	cond := Condition{Signal: "geo_country", Op: "neq", Value: "US"}
	assert.True(t, evalCondition(cond, map[string]any{"geo_country": "IN"}))
	assert.False(t, evalCondition(cond, map[string]any{"geo_country": "US"}))
}

func TestEvalCondition_Numeric(t *testing.T) {
	tests := []struct {
		name     string
		op       string
		value    any
		actual   any
		expected bool
	}{
		{"gt true", "gt", float64(5), float64(10), true},
		{"gt false", "gt", float64(10), float64(5), false},
		{"gte equal", "gte", float64(3), float64(3), true},
		{"lt true", "lt", float64(10), float64(5), true},
		{"lte equal", "lte", float64(3), float64(3), true},
		{"gte int64", "gte", float64(3), int64(5), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cond := Condition{Signal: "score", Op: tt.op, Value: tt.value}
			assert.Equal(t, tt.expected, evalCondition(cond, map[string]any{"score": tt.actual}))
		})
	}
}

func TestEvalCondition_In(t *testing.T) {
	cond := Condition{Signal: "device_trust", Op: "in", Value: []any{"trusted", "high"}}
	assert.True(t, evalCondition(cond, map[string]any{"device_trust": "trusted"}))
	assert.True(t, evalCondition(cond, map[string]any{"device_trust": "high"}))
	assert.False(t, evalCondition(cond, map[string]any{"device_trust": "unknown"}))
}

func TestEvalCondition_Between(t *testing.T) {
	cond := Condition{Signal: "amount", Op: "between", Value: []any{float64(100), float64(1000)}}
	assert.True(t, evalCondition(cond, map[string]any{"amount": float64(500)}))
	assert.True(t, evalCondition(cond, map[string]any{"amount": float64(100)}))
	assert.True(t, evalCondition(cond, map[string]any{"amount": float64(1000)}))
	assert.False(t, evalCondition(cond, map[string]any{"amount": float64(1001)}))
}

func TestEvalCondition_Regex(t *testing.T) {
	cond := Condition{Signal: "ua_browser", Op: "regex", Value: "^(chrome|firefox)$"}
	assert.True(t, evalCondition(cond, map[string]any{"ua_browser": "chrome"}))
	assert.True(t, evalCondition(cond, map[string]any{"ua_browser": "firefox"}))
	assert.False(t, evalCondition(cond, map[string]any{"ua_browser": "safari"}))
}

func TestEvalCondition_All(t *testing.T) {
	cond := Condition{
		All: []Condition{
			{Signal: "new_device", Op: "eq", Value: true},
			{Signal: "new_country", Op: "eq", Value: true},
		},
	}
	assert.True(t, evalCondition(cond, map[string]any{"new_device": true, "new_country": true}))
	assert.False(t, evalCondition(cond, map[string]any{"new_device": true, "new_country": false}))
}

func TestEvalCondition_Any(t *testing.T) {
	cond := Condition{
		Any: []Condition{
			{Signal: "new_device", Op: "eq", Value: true},
			{Signal: "new_country", Op: "eq", Value: true},
		},
	}
	assert.True(t, evalCondition(cond, map[string]any{"new_device": false, "new_country": true}))
	assert.False(t, evalCondition(cond, map[string]any{"new_device": false, "new_country": false}))
}

func TestEvalCondition_Not(t *testing.T) {
	inner := Condition{Signal: "new_device", Op: "eq", Value: true}
	cond := Condition{Not: &inner}
	assert.True(t, evalCondition(cond, map[string]any{"new_device": false}))
	assert.False(t, evalCondition(cond, map[string]any{"new_device": true}))
}

func TestEvalCondition_Nested(t *testing.T) {
	cond := Condition{
		All: []Condition{
			{Signal: "new_device", Op: "eq", Value: true},
			{
				Any: []Condition{
					{Signal: "high_risk_geo", Op: "eq", Value: true},
					{Signal: "vpn_or_tor", Op: "eq", Value: true},
				},
			},
		},
	}
	assert.True(t, evalCondition(cond, map[string]any{
		"new_device": true, "high_risk_geo": true, "vpn_or_tor": false,
	}))
	assert.False(t, evalCondition(cond, map[string]any{
		"new_device": true, "high_risk_geo": false, "vpn_or_tor": false,
	}))
}

func TestEvaluator_Evaluate(t *testing.T) {
	tenantID := uuid.New()

	newDeviceCond, _ := json.Marshal(map[string]any{
		"signal": "new_device", "op": "eq", "value": true,
	})
	trustedCond, _ := json.Marshal(map[string]any{
		"all": []any{
			map[string]any{"signal": "new_device", "op": "eq", "value": false},
			map[string]any{"signal": "device_trust", "op": "in", "value": []any{"trusted", "high"}},
		},
	})
	shadowCond, _ := json.Marshal(map[string]any{
		"signal": "odd_hour", "op": "eq", "value": true,
	})

	rules := []Rule{
		{ID: uuid.New(), TenantID: tenantID, Name: "New Device", Condition: newDeviceCond, Weight: 25, ReasonCode: "NEW_DEVICE", Mode: "enforce", Enabled: true},
		{ID: uuid.New(), TenantID: tenantID, Name: "Trusted Device", Condition: trustedCond, Weight: -15, ReasonCode: "KNOWN_TRUSTED_DEVICE", Mode: "enforce", Enabled: true},
		{ID: uuid.New(), TenantID: tenantID, Name: "Shadow Rule", Condition: shadowCond, Weight: 10, ReasonCode: "ODD_HOUR", Mode: "shadow", Enabled: true},
	}

	eval := NewEvaluator(rules)
	ctx := context.Background()

	t.Run("new device triggers rule", func(t *testing.T) {
		hits, err := eval.Evaluate(ctx, tenantID, map[string]any{
			"new_device": true, "device_trust": "unknown",
		})
		require.NoError(t, err)
		require.Len(t, hits, 1)
		assert.Equal(t, "NEW_DEVICE", hits[0].ReasonCode)
		assert.Equal(t, 25, hits[0].Weight)
	})

	t.Run("trusted device triggers negative weight", func(t *testing.T) {
		hits, err := eval.Evaluate(ctx, tenantID, map[string]any{
			"new_device": false, "device_trust": "trusted",
		})
		require.NoError(t, err)
		require.Len(t, hits, 1)
		assert.Equal(t, "KNOWN_TRUSTED_DEVICE", hits[0].ReasonCode)
		assert.Equal(t, -15, hits[0].Weight)
	})

	t.Run("shadow rule included in hits with mode", func(t *testing.T) {
		hits, err := eval.Evaluate(ctx, tenantID, map[string]any{
			"new_device": true, "odd_hour": true, "device_trust": "unknown",
		})
		require.NoError(t, err)
		require.Len(t, hits, 2)

		var shadow *RuleHit
		for i, h := range hits {
			if h.Mode == "shadow" {
				shadow = &hits[i]
			}
		}
		require.NotNil(t, shadow)
		assert.Equal(t, "ODD_HOUR", shadow.ReasonCode)
	})

	t.Run("wrong tenant returns no hits", func(t *testing.T) {
		hits, err := eval.Evaluate(ctx, uuid.New(), map[string]any{"new_device": true})
		require.NoError(t, err)
		assert.Empty(t, hits)
	})
}

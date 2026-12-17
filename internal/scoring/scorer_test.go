package scoring

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/snigdhask/risk-engine/internal/rules"
	"github.com/stretchr/testify/assert"
)

func TestWeightedScorer_Score(t *testing.T) {
	scorer := NewWeightedScorer()
	ctx := context.Background()

	tests := []struct {
		name         string
		hits         []rules.RuleHit
		expectedRisk int
	}{
		{
			name:         "no hits = zero",
			hits:         nil,
			expectedRisk: 0,
		},
		{
			name: "single enforce rule",
			hits: []rules.RuleHit{
				{RuleID: uuid.New(), ReasonCode: "NEW_DEVICE", Weight: 25, Mode: "enforce"},
			},
			expectedRisk: 25,
		},
		{
			name: "shadow rules excluded from score",
			hits: []rules.RuleHit{
				{RuleID: uuid.New(), ReasonCode: "NEW_DEVICE", Weight: 25, Mode: "enforce"},
				{RuleID: uuid.New(), ReasonCode: "ODD_HOUR", Weight: 10, Mode: "shadow"},
			},
			expectedRisk: 25,
		},
		{
			name: "multiple enforced rules sum",
			hits: []rules.RuleHit{
				{RuleID: uuid.New(), ReasonCode: "NEW_DEVICE", Weight: 25, Mode: "enforce"},
				{RuleID: uuid.New(), ReasonCode: "NEW_COUNTRY", Weight: 20, Mode: "enforce"},
				{RuleID: uuid.New(), ReasonCode: "ODD_HOUR", Weight: 10, Mode: "enforce"},
			},
			expectedRisk: 55,
		},
		{
			name: "negative weight reduces score",
			hits: []rules.RuleHit{
				{RuleID: uuid.New(), ReasonCode: "NEW_DEVICE", Weight: 25, Mode: "enforce"},
				{RuleID: uuid.New(), ReasonCode: "KNOWN_TRUSTED_DEVICE", Weight: -15, Mode: "enforce"},
			},
			expectedRisk: 10,
		},
		{
			name: "clamp at 0",
			hits: []rules.RuleHit{
				{RuleID: uuid.New(), ReasonCode: "KNOWN_TRUSTED_DEVICE", Weight: -15, Mode: "enforce"},
			},
			expectedRisk: 0,
		},
		{
			name: "clamp at 100",
			hits: []rules.RuleHit{
				{RuleID: uuid.New(), ReasonCode: "A", Weight: 50, Mode: "enforce"},
				{RuleID: uuid.New(), ReasonCode: "B", Weight: 40, Mode: "enforce"},
				{RuleID: uuid.New(), ReasonCode: "C", Weight: 30, Mode: "enforce"},
			},
			expectedRisk: 100,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := scorer.Score(ctx, tt.hits)
			assert.Equal(t, tt.expectedRisk, result.RiskScore)
			assert.Equal(t, 100-tt.expectedRisk, result.TrustScore)
		})
	}
}

func TestWeightedScorer_Reasons(t *testing.T) {
	scorer := NewWeightedScorer()
	ctx := context.Background()

	hits := []rules.RuleHit{
		{RuleID: uuid.New(), ReasonCode: "NEW_DEVICE", Weight: 25, Mode: "enforce"},
		{RuleID: uuid.New(), ReasonCode: "ODD_HOUR", Weight: 10, Mode: "shadow"},
	}

	result := scorer.Score(ctx, hits)
	assert.Len(t, result.Reasons, 1)
	assert.Equal(t, "NEW_DEVICE", result.Reasons[0].Code)
}

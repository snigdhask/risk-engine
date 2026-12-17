package scoring

import (
	"context"

	"github.com/snigdhask/risk-engine/internal/rules"
)

type ScoreResult struct {
	RiskScore  int
	TrustScore int
	Reasons    []Reason
}

type Reason struct {
	Code   string `json:"code"`
	Weight int    `json:"weight"`
}

type Scorer interface {
	Score(ctx context.Context, hits []rules.RuleHit) ScoreResult
}

type WeightedScorer struct{}

func NewWeightedScorer() *WeightedScorer {
	return &WeightedScorer{}
}

func (s *WeightedScorer) Score(ctx context.Context, hits []rules.RuleHit) ScoreResult {
	total := 0
	var reasons []Reason

	for _, hit := range hits {
		if hit.Mode != "enforce" {
			continue
		}
		total += hit.Weight
		reasons = append(reasons, Reason{
			Code:   hit.ReasonCode,
			Weight: hit.Weight,
		})
	}

	risk := clamp(total, 0, 100)
	return ScoreResult{
		RiskScore:  risk,
		TrustScore: 100 - risk,
		Reasons:    reasons,
	}
}

func clamp(v, min, max int) int {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

package decision

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
)

type Decision string

const (
	Allow    Decision = "allow"
	StepUp   Decision = "step_up"
	Restrict Decision = "restrict"
	Deny     Decision = "deny"
)

type PolicyResult struct {
	Decision           Decision
	RecommendedActions []string
	ListHit            string
}

type Thresholds struct {
	Low    SensitivityThresholds `json:"low"`
	Medium SensitivityThresholds `json:"medium"`
	High   SensitivityThresholds `json:"high"`
}

type SensitivityThresholds struct {
	StepUp   int `json:"step_up"`
	Restrict int `json:"restrict"`
	Deny     int `json:"deny"`
}

type PolicyResolver interface {
	Resolve(ctx context.Context, tenantID uuid.UUID, score int, sensitivity string) (*PolicyResult, error)
}

type ListChecker interface {
	CheckAllowList(ctx context.Context, tenantID uuid.UUID, ip, deviceID, userID string) (bool, error)
	CheckBlockList(ctx context.Context, tenantID uuid.UUID, ip, deviceID, userID string) (bool, string, error)
}

type Resolver struct {
	thresholds  Thresholds
	version     int
	listChecker ListChecker
}

func NewResolver(thresholdsJSON json.RawMessage, version int, listChecker ListChecker) (*Resolver, error) {
	var t Thresholds
	if err := json.Unmarshal(thresholdsJSON, &t); err != nil {
		return nil, fmt.Errorf("parsing thresholds: %w", err)
	}
	return &Resolver{thresholds: t, version: version, listChecker: listChecker}, nil
}

func (r *Resolver) Version() int { return r.version }

func (r *Resolver) Resolve(ctx context.Context, tenantID uuid.UUID, score int, sensitivity string, ip, deviceID, userID string) (*PolicyResult, error) {
	if r.listChecker != nil {
		allowed, err := r.listChecker.CheckAllowList(ctx, tenantID, ip, deviceID, userID)
		if err != nil {
			return nil, fmt.Errorf("checking allow list: %w", err)
		}
		if allowed {
			return &PolicyResult{Decision: Allow, ListHit: "allow"}, nil
		}

		blocked, reason, err := r.listChecker.CheckBlockList(ctx, tenantID, ip, deviceID, userID)
		if err != nil {
			return nil, fmt.Errorf("checking block list: %w", err)
		}
		if blocked {
			return &PolicyResult{Decision: Deny, ListHit: "block:" + reason}, nil
		}
	}

	t := r.thresholdsForSensitivity(sensitivity)
	d := r.resolve(score, t)
	actions := recommendedActions(d)

	return &PolicyResult{
		Decision:           d,
		RecommendedActions: actions,
	}, nil
}

func (r *Resolver) thresholdsForSensitivity(sensitivity string) SensitivityThresholds {
	switch sensitivity {
	case "high":
		return r.thresholds.High
	case "medium":
		return r.thresholds.Medium
	default:
		return r.thresholds.Low
	}
}

func (r *Resolver) resolve(score int, t SensitivityThresholds) Decision {
	switch {
	case score >= t.Deny:
		return Deny
	case score >= t.Restrict:
		return Restrict
	case score >= t.StepUp:
		return StepUp
	default:
		return Allow
	}
}

func recommendedActions(d Decision) []string {
	switch d {
	case StepUp:
		return []string{"require_mfa"}
	case Restrict:
		return []string{"require_mfa", "limit_permissions"}
	case Deny:
		return []string{"block_access", "notify_security"}
	default:
		return nil
	}
}

func DefaultThresholds() json.RawMessage {
	t := Thresholds{
		Low:    SensitivityThresholds{StepUp: 60, Restrict: 80, Deny: 90},
		Medium: SensitivityThresholds{StepUp: 40, Restrict: 65, Deny: 85},
		High:   SensitivityThresholds{StepUp: 30, Restrict: 60, Deny: 80},
	}
	b, _ := json.Marshal(t)
	return b
}

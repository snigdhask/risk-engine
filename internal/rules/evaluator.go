package rules

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

type Rule struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	Name       string
	Condition  json.RawMessage
	Weight     int
	ReasonCode string
	Mode       string // "enforce" or "shadow"
	Enabled    bool
}

type RuleHit struct {
	RuleID     uuid.UUID `json:"rule_id"`
	ReasonCode string    `json:"reason_code"`
	Weight     int       `json:"weight"`
	Mode       string    `json:"mode"`
}

type RuleEvaluator interface {
	Evaluate(ctx context.Context, tenantID uuid.UUID, signals map[string]any) ([]RuleHit, error)
}

type Evaluator struct {
	rules []Rule
}

func NewEvaluator(rules []Rule) *Evaluator {
	return &Evaluator{rules: rules}
}

func (e *Evaluator) Evaluate(ctx context.Context, tenantID uuid.UUID, signals map[string]any) ([]RuleHit, error) {
	var hits []RuleHit

	for _, rule := range e.rules {
		if rule.TenantID != tenantID || !rule.Enabled {
			continue
		}

		var cond Condition
		if err := json.Unmarshal(rule.Condition, &cond); err != nil {
			return nil, fmt.Errorf("parsing condition for rule %s: %w", rule.ReasonCode, err)
		}

		if evalCondition(cond, signals) {
			hits = append(hits, RuleHit{
				RuleID:     rule.ID,
				ReasonCode: rule.ReasonCode,
				Weight:     rule.Weight,
				Mode:       rule.Mode,
			})
		}
	}

	return hits, nil
}

type Condition struct {
	Signal string        `json:"signal,omitempty"`
	Op     string        `json:"op,omitempty"`
	Value  any           `json:"value,omitempty"`
	All    []Condition   `json:"all,omitempty"`
	Any    []Condition   `json:"any,omitempty"`
	Not    *Condition    `json:"not,omitempty"`
}

func evalCondition(c Condition, signals map[string]any) bool {
	if len(c.All) > 0 {
		for _, sub := range c.All {
			if !evalCondition(sub, signals) {
				return false
			}
		}
		return true
	}

	if len(c.Any) > 0 {
		for _, sub := range c.Any {
			if evalCondition(sub, signals) {
				return true
			}
		}
		return false
	}

	if c.Not != nil {
		return !evalCondition(*c.Not, signals)
	}

	if c.Signal != "" && c.Op != "" {
		return evalPredicate(c.Signal, c.Op, c.Value, signals)
	}

	return false
}

func evalPredicate(signal, op string, expected any, signals map[string]any) bool {
	actual, exists := signals[signal]
	if !exists {
		return false
	}

	switch op {
	case "eq":
		return compare(actual, expected) == 0
	case "neq":
		return compare(actual, expected) != 0
	case "gt":
		return compare(actual, expected) > 0
	case "gte":
		return compare(actual, expected) >= 0
	case "lt":
		return compare(actual, expected) < 0
	case "lte":
		return compare(actual, expected) <= 0
	case "in":
		return evalIn(actual, expected)
	case "between":
		return evalBetween(actual, expected)
	case "regex":
		return evalRegex(actual, expected)
	default:
		return false
	}
}

func compare(a, b any) int {
	af := toFloat(a)
	bf := toFloat(b)
	if af != nil && bf != nil {
		switch {
		case *af < *bf:
			return -1
		case *af > *bf:
			return 1
		default:
			return 0
		}
	}

	as := fmt.Sprintf("%v", a)
	bs := fmt.Sprintf("%v", b)
	return strings.Compare(as, bs)
}

func toFloat(v any) *float64 {
	switch n := v.(type) {
	case float64:
		return &n
	case float32:
		f := float64(n)
		return &f
	case int:
		f := float64(n)
		return &f
	case int64:
		f := float64(n)
		return &f
	case json.Number:
		if f, err := n.Float64(); err == nil {
			return &f
		}
	case bool:
		if n {
			f := 1.0
			return &f
		}
		f := 0.0
		return &f
	}
	return nil
}

func evalIn(actual, expected any) bool {
	list, ok := expected.([]any)
	if !ok {
		return false
	}
	for _, item := range list {
		if compare(actual, item) == 0 {
			return true
		}
	}
	return false
}

func evalBetween(actual, expected any) bool {
	bounds, ok := expected.([]any)
	if !ok || len(bounds) != 2 {
		return false
	}
	return compare(actual, bounds[0]) >= 0 && compare(actual, bounds[1]) <= 0
}

func evalRegex(actual, expected any) bool {
	pattern, ok := expected.(string)
	if !ok {
		return false
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(fmt.Sprintf("%v", actual))
}

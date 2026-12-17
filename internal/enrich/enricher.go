package enrich

import (
	"context"
	"net/netip"
	"time"

	"github.com/google/uuid"
)

type EventContext struct {
	TenantID   uuid.UUID
	UserID     uuid.UUID
	SessionID  uuid.UUID
	DeviceID   string
	EventType  string
	IP         netip.Addr
	UserAgent  string
	OccurredAt time.Time
	Attributes map[string]any
	Signals    map[string]any
}

type Enricher interface {
	Name() string
	Enrich(ctx context.Context, ec *EventContext) error
}

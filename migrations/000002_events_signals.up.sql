-- 000002_events_signals.up.sql
-- Events (JSONB payload) and derived signals

CREATE TABLE events (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id     UUID REFERENCES users(id) ON DELETE SET NULL,
    session_id  UUID REFERENCES sessions(id) ON DELETE SET NULL,
    device_id   UUID REFERENCES devices(id) ON DELETE SET NULL,
    event_type  TEXT NOT NULL,
    payload     JSONB NOT NULL DEFAULT '{}',
    ip_address  INET,
    user_agent  TEXT,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_events_tenant_user_time ON events (tenant_id, user_id, occurred_at DESC);
CREATE INDEX idx_events_tenant_type ON events (tenant_id, event_type);
CREATE INDEX idx_events_tenant_session ON events (tenant_id, session_id);
CREATE INDEX idx_events_occurred ON events (occurred_at DESC);

-- Signals derived during enrichment
CREATE TABLE signals (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id    UUID NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    value       JSONB NOT NULL,
    source      TEXT NOT NULL DEFAULT 'enrichment',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_signals_event ON signals (event_id);
CREATE INDEX idx_signals_tenant_name ON signals (tenant_id, name);

-- 000004_assessments_decisions.up.sql
-- Risk assessments and decisions (persisted transactionally)

CREATE TABLE risk_assessments (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    event_id        UUID REFERENCES events(id) ON DELETE SET NULL,
    user_id         UUID REFERENCES users(id) ON DELETE SET NULL,
    session_id      UUID REFERENCES sessions(id) ON DELETE SET NULL,
    risk_score      INT NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    rule_hits       JSONB NOT NULL DEFAULT '[]',
    factors         JSONB NOT NULL DEFAULT '{}',
    policy_version  INT NOT NULL,
    evaluated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_assessments_tenant_user ON risk_assessments (tenant_id, user_id, evaluated_at DESC);
CREATE INDEX idx_assessments_tenant_event ON risk_assessments (tenant_id, event_id);

CREATE TABLE decisions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    assessment_id   UUID NOT NULL REFERENCES risk_assessments(id) ON DELETE CASCADE,
    decision        TEXT NOT NULL CHECK (decision IN ('allow', 'step_up', 'restrict', 'deny')),
    reasons         JSONB NOT NULL DEFAULT '[]',
    actions         JSONB NOT NULL DEFAULT '[]',
    list_hit        TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_decisions_tenant ON decisions (tenant_id, created_at DESC);
CREATE INDEX idx_decisions_assessment ON decisions (assessment_id);

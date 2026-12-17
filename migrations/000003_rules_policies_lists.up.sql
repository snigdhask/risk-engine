-- 000003_rules_policies_lists.up.sql
-- Rules, policies, and allow/block lists

CREATE TABLE rules (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    condition   JSONB NOT NULL,
    weight      INT NOT NULL DEFAULT 0,
    reason_code TEXT NOT NULL,
    version     INT NOT NULL DEFAULT 1,
    mode        TEXT NOT NULL DEFAULT 'enforce' CHECK (mode IN ('enforce', 'shadow')),
    enabled     BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, reason_code)
);

CREATE INDEX idx_rules_tenant_enabled ON rules (tenant_id, enabled);
CREATE INDEX idx_rules_tenant_mode ON rules (tenant_id, mode);

-- Policies define score-to-decision thresholds
CREATE TABLE policies (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    version     INT NOT NULL DEFAULT 1,
    thresholds  JSONB NOT NULL,
    overrides   JSONB NOT NULL DEFAULT '{}',
    active      BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, version)
);

CREATE INDEX idx_policies_tenant_active ON policies (tenant_id, active);

-- Allow/block lists
CREATE TABLE lists (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    list_type   TEXT NOT NULL CHECK (list_type IN ('allow', 'block')),
    entity_type TEXT NOT NULL CHECK (entity_type IN ('ip', 'device', 'user')),
    value       TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    expires_at  TIMESTAMPTZ,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_lists_tenant_lookup ON lists (tenant_id, list_type, entity_type, value);
CREATE INDEX idx_lists_tenant_type ON lists (tenant_id, list_type);

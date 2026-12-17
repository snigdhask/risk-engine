# ASRE — Adaptive Security and Risk Engine

A standalone, multi-tenant REST service that continuously evaluates how much a user, session, or device should be trusted. Client applications send events with contextual signals and ASRE returns an explainable risk decision: **allow**, **step_up**, **restrict**, or **deny**.

## Architecture

```
Client Request
       │
       ▼
┌──────────────┐
│  Auth (API   │  ← SHA-256 peppered key lookup
│  Key + Tenant│
└──────┬───────┘
       │
       ▼
┌──────────────┐     ┌──────────────┐
│   Enrichment │────▶│   Signals    │
│   Pipeline   │     │  (geo, UA,   │
│  (concurrent)│     │  device, etc)│
└──────┬───────┘     └──────────────┘
       │
       ▼
┌──────────────┐     ┌──────────────┐
│ Rule Engine  │────▶│  Rule Hits   │
│ (JSON conds) │     │  (w/ weights)│
└──────┬───────┘     └──────────────┘
       │
       ▼
┌──────────────┐     ┌──────────────┐
│   Scorer     │────▶│  Risk Score  │
│ (weighted    │     │  (0–100)     │
│  sum, clamp) │     └──────────────┘
└──────┬───────┘
       │
       ▼
┌──────────────┐     ┌──────────────┐
│   Policy     │────▶│  Decision    │
│   Resolver   │     │  + Actions   │
└──────────────┘     └──────────────┘
```

## Tech Stack

- **Go 1.26** — modular monolith, single binary
- **chi** — HTTP router
- **PostgreSQL 15** — pgx driver, sqlc for type-safe queries
- **golang-migrate** — schema migrations
- **koanf** — config (env vars + optional YAML)
- **slog** — structured JSON logging
- **Prometheus** — metrics at `/metrics`

## Quick Start

### Prerequisites
- Go 1.26+
- Docker & Docker Compose
- (Optional) `sqlc`, `golangci-lint`, `migrate` CLI

### 1. Start infrastructure

```bash
make docker-up
```

This starts Postgres 15 and the ASRE app. Migrations run automatically on startup.

### 2. Local development (without Docker)

```bash
# Start Postgres (or use docker compose for just the DB)
docker compose -f deployments/docker-compose.yml up postgres -d

# Copy and edit env
cp .env.example .env

# Run migrations and start
make run
```

### 3. Seed demo data

```bash
make seed
```

This creates a demo tenant, an API key (printed once), sample users/devices, starter rules, and the default policy. **Save the API key** — it's shown once.

### 4. Test the evaluate endpoint

```bash
curl -s -X POST http://localhost:8080/v1/risk/evaluate \
  -H "Authorization: Bearer <YOUR_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "u_alice",
    "session_id": "s_123",
    "event_type": "fund_transfer",
    "resource_sensitivity": "high",
    "context": {
      "ip": "203.0.113.42",
      "user_agent": "Mozilla/5.0 Chrome/120.0",
      "device_id": "d_alice_laptop",
      "timestamp": "2026-12-17T10:30:00Z"
    },
    "attributes": {"amount": 4500, "currency": "INR"}
  }' | python -m json.tool
```

**Expected response:**

```json
{
  "decision_id": "...",
  "decision": "allow",
  "risk_score": 0,
  "trust_score": 100,
  "reasons": [],
  "recommended_actions": [],
  "policy_version": 1,
  "evaluated_at": "..."
}
```

A known, trusted device from a known location → **allow** with score 0.

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/healthz` | Liveness probe |
| `GET` | `/readyz` | Readiness probe (checks DB) |
| `GET` | `/metrics` | Prometheus metrics |
| `POST` | `/v1/events` | Ingest events (single or batch) |
| `POST` | `/v1/risk/evaluate` | Evaluate risk and return decision |
| `GET` | `/v1/decisions/{id}` | Retrieve a past decision |

All `/v1/*` endpoints require an API key via `Authorization: Bearer <key>` or `X-API-Key` header.

## Configuration

Environment variables (prefix `ASRE_`):

| Variable | Default | Description |
|----------|---------|-------------|
| `ASRE_SERVER_PORT` | `8080` | HTTP port |
| `ASRE_DB_HOST` | `localhost` | Postgres host |
| `ASRE_DB_PORT` | `5432` | Postgres port |
| `ASRE_DB_USER` | `postgres` | Postgres user |
| `ASRE_DB_PASSWORD` | _(empty)_ | Postgres password |
| `ASRE_DB_NAME` | `risk_engine` | Database name |
| `ASRE_DB_SSLMODE` | `disable` | SSL mode |
| `ASRE_DB_MAX_CONNS` | `25` | Max pool connections |
| `ASRE_DB_MIN_CONNS` | `5` | Min pool connections |
| `ASRE_LOG_LEVEL` | `info` | Log level (debug/info/warn/error) |
| `ASRE_AUTH_KEY_PEPPER` | _(empty)_ | Pepper for API key hashing |
| `ASRE_CONFIG` | _(empty)_ | Path to optional YAML config file |

## Makefile Targets

```
make run          # Run locally
make build        # Build binary to bin/
make test         # Run all tests
make lint         # Run golangci-lint
make migrate-up   # Apply migrations
make migrate-down # Rollback one migration
make sqlc         # Regenerate sqlc code
make docker-up    # Start via Docker Compose
make docker-down  # Stop Docker Compose
make seed         # Seed demo data
```

## Risk Logic

**Signals derived**: `new_device`, `new_country`, `new_ip`, `impossible_travel`, `login_velocity`, `failed_login_streak`, `odd_hour`, `vpn_or_tor`, `high_risk_geo`, `device_trust`, `device_confirmed`.

**Starter rules** (seeded):

| Rule | Weight | Trigger |
|------|--------|---------|
| NEW_DEVICE | +25 | First time seeing this device |
| NEW_COUNTRY | +20 | First time from this country |
| NEW_DEVICE_NEW_COUNTRY | +35 | Both new device and new country |
| IMPOSSIBLE_TRAVEL | +45 | Speed > 900 km/h from last event |
| FAILED_LOGIN_STREAK | +30 | 3+ recent failed logins |
| ODD_HOUR | +10 | Activity between 23:00–06:00 |
| VPN_OR_TOR | +15 | VPN/Tor detected |
| HIGH_RISK_GEO | +20 | Country in high-risk list |
| KNOWN_TRUSTED_DEVICE | -15 | Known device with high/trusted trust |

**Score** = clamp(sum of enforced weights, 0, 100). Shadow rules are evaluated and logged but don't affect the score.

**Default policy thresholds**:

| Sensitivity | Step Up | Restrict | Deny |
|-------------|---------|----------|------|
| Low | 60 | 80 | 90 |
| Medium | 40 | 65 | 85 |
| High | 30 | 60 | 80 |

## Testing

```bash
make test
```

Covers: rule evaluation (all operators, combinators, nesting), scoring (weights, clamping, shadow exclusion), policy resolution (all sensitivity levels, list short-circuits).

## Project Structure

```
cmd/asre-server/        Entry point, graceful shutdown
internal/
  api/                  Router, middleware, response helpers
    handlers/           HTTP handlers (health, events, evaluate)
    middleware/         Request ID, logging
    respond/            JSON response helpers
  auth/                 API key hashing, auth middleware, tenant context
  config/               koanf-based configuration
  decision/             Policy resolution, allow/block lists
  enrich/               Enrichment pipeline (geo, UA, device, signals)
  rules/                Rule model, condition evaluator
  scoring/              Weighted risk scorer
  store/                pgx pool, migrations, sqlc queries
    queries/            SQL query files for sqlc
    sqlcgen/            Generated Go code (do not edit)
  telemetry/            slog setup
migrations/             SQL migration files
deployments/            Dockerfile, docker-compose.yml
scripts/seed/           Demo data seeder
```

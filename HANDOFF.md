# Go backend handoff

## What this repository is

This is the incremental Go API for ChamaCore, built as a Gin modular monolith
with PostgreSQL access through `pgxpool`. It is not yet a full replacement for
the Python API. The service reuses the existing PostgreSQL schema and does not
run migrations; apply the established Alembic migrations from the Python
backend checkout before starting Go against that database.

The module path is `github.com/Thorium234/goChama`. The route inventory and
configuration reference are in [README.md](README.md).

## Local setup

Use Go 1.25 or newer and a reachable PostgreSQL database with the existing
schema migrated. Configure these required variables in the shell or a local,
untracked environment file:

- `CHAMACORE_DATABASE_URL`
- `CHAMACORE_JWT_SECRET_KEY` (at least 32 bytes; do not use the development
  value in production)
- `CHAMACORE_CREDENTIAL_ENCRYPTION_KEY` (Base64-encoded random 32-byte key)

The credential-encryption key protects stored provider credentials. Back it up
securely and retain old key versions during rotation; losing it makes existing
encrypted credentials unreadable. Never commit runtime secrets.

From this directory:

```powershell
go mod download
go test ./...
go vet ./...
go build ./cmd/chamacore
go run ./cmd/chamacore
```

The listener defaults to `:8000`. `/health` is a liveness check; `/ready`
requires PostgreSQL and returns 503 when the database is unavailable.

## Authorization and verification status

Authenticated access tokens are bound to database refresh-session rows and the
session is checked on each authenticated request. Membership and role checks
are applied by the Chama-scoped handlers. Revocation, password changes,
logout, account deletion, and deactivation are intended to invalidate existing
access tokens.

The automated suite includes a unit test that rejects a token after its
session is revoked. It does **not** yet provide PostgreSQL-backed integration
coverage for ownership isolation, transaction concurrency, or all endpoint
authorization paths. A live database connection was not verified in the
preceding development session. Before relying on the service, bring up a
migrated test database and add integration cases for cross-Chama and
cross-member access, revoked sessions, role boundaries, and financial
transactions.

## Current boundaries and next work

The README lists implemented routes and known parity gaps. In particular,
payment initiation/status and callback processing, statements, notifications,
and several Python API capabilities are not ported. Keep unsupported flows on
the Python service until their Go routes and contract tests are complete.

Recommended takeover order:

1. Establish PostgreSQL integration tests for ownership, revocation, and
   financial invariants.
2. Port payment intent/provider initiation and callback handling; keep provider
   callbacks directed at Python until the Go handlers exist.
3. Finish response/error contract parity and route-by-route tests.
4. Port remaining agreed features without changing the existing schema
   decisions or inferring the D-07/D-09/D-10 behavior.
5. Benchmark with representative data and production-like PostgreSQL before
   planning a cutover.

The target of one million registered accounts is not a measured capacity
claim. Throughput, concurrency, latency, and database sizing remain untested.
When scaling replicas, check `replicas × CHAMACORE_DB_MAX_CONNS` against the
database connection budget and evaluate a pooler such as PgBouncer.

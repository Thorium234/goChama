# ChamaCore Go backend (incremental port)

This is a new, separate Go service using Gin and PostgreSQL via `pgxpool`. It is
a modular monolith, not a microservices rewrite. It can share the **existing
PostgreSQL schema** with the Python service: it adds no migration and does not
redefine tables. Apply the existing Alembic history from the Python backend
checkout (in the original workspace this is `pybased/chamacore`) before
running it. Do not point this service at an unmigrated database.

## Status and parity

This is an explicitly incomplete vertical slice, not a drop-in replacement
for the Python API. Implemented behavior:

- `GET /`, `GET /health`, and DB-backed `GET /ready`.
- Authenticated `GET /api/v1/auth/me`, OAuth2 form `POST /api/v1/auth/token`,
  rotating single-use `POST /api/v1/auth/refresh`, `POST /api/v1/auth/logout`,
  `POST /api/v1/auth/register`, `POST /api/v1/auth/me/member-link`,
  `POST /api/v1/auth/change-password`, and `POST /api/v1/auth/delete-account`.
- `GET /api/v1/chamas` and `GET /api/v1/chamas/{chama_id}` with active
  membership scoping; `POST /api/v1/chamas` and chairperson-only
  `PATCH /api/v1/chamas/{chama_id}`.
- Membership creation/list/status and role list/assign/remove routes under
  `/api/v1/chamas/{chama_id}`. These use active-membership authorization,
  leadership-role checks, transactional membership-number allocation,
  registration-fee snapshots, and audit events. Newly created members receive
  linked accounts with a temporary government-ID password and forced change.
- Registration-fee reads, waiver, payment, reversal, and payment-history routes.
  Payment and reversal state changes, compensating ledger entries, and audit
  events are committed atomically.
- Contribution creation/list/confirmation/reversal and Chama/member share-read
  routes. Confirmation creates share units and posts the corresponding ledger
  transaction atomically; reversal preserves historical share rows and posts a
  compensating ledger transaction.
- Read-only ledger history, account-balance, and account-entry routes. Reads
  are restricted to active Chama leadership, paginated with bounded keyset
  cursors, and balances are derived from append-only ledger entries. No public
  ledger-writing endpoint exists.
- Loan application, submit/approve/reject/cancel/disbursement, repayment
  recording/history/reversal, and member-scoped loan reads. Eligibility,
  5% flat interest, half-up cent rounding, maturity dates, interest-first
  allocation, and outstanding balances follow ADR-020. Repayment state,
  compensating ledger entries, and audit records are transactional.
- Payout request/list, approve/reject/process/fail/complete/reverse lifecycle
  routes. Member share-value caps, no self-approval, role checks, ledger
  postings/reversals, and audit records follow ADR-021 and are transactional.
  Loan disbursement and payout completion lock the Cash account row before
  checking available cash; no Chama-wide financial write lock is used.
- `GET /api/v1/chamas/{chama_id}/audit-events` for active Chama leadership,
  returning the contract's newest-first `AuditEventOut` array with `payload`
  and bounded pagination (default limit 200).
- `GET /api/v1/chamas/{chama_id}/analytics/collections`, deriving the last 12
  calendar months of net Cash-account collections and reversal effects from
  the ledger. Leadership receives group totals; other active members receive
  only their own totals. Decimal amounts remain exact JSON numbers.
- Global `/api/v1/platform` administration routes for statistics, Chama
  search/detail and audited lifecycle transitions, safe user search, user
  password-change/deactivation/reactivation controls, and admin-grant
  management. These routes require `PLATFORM_ADMIN`; that grant alone does not
  grant Chama membership or financial/membership permissions. User deactivation
  revokes refresh sessions, and last-active-admin protections are serialized
  with admin-role changes.
- Payment-connection create/list/get/validate/replace/disable/delete routes.
  Active members can read connections; chairpersons own lifecycle changes.
  Validation is also available to any active Chama member as directed by the
  payment-connection ADR. Credentials are sealed with schema-compatible
  AES-256-GCM envelopes and connection-scoped AAD; old key versions remain
  decryptable during rotation. Only Daraja adapters are registered, with
  bounded HTTP timeouts and provider credentials never returned in API output.
  Daraja C2B Register-URL activation is ported; its callback/webhook handlers
  are not yet available in this service, so do not activate C2B URLs against
  this Go service until callback routes are ported.
- Passwords use the documented 8–128 character policy. Account deletion
  revokes refresh sessions and protects the last active platform administrator.
- Request IDs, structured JSON request logs, production security headers,
  parameterized SQL, bounded DB request contexts, DB connection pool limits,
  and graceful shutdown.
- Domain-only exact decimal and double-entry/idempotency validation helpers;
  no public ledger-writing endpoint exists.

Not yet ported: interactive API docs/OpenAPI; payment intents/attempts and
provider payment initiation/status; C2B callback/webhook processing; statements,
Prometheus metrics, CORS, and complete endpoint-specific error/validation
details. These paths are not registered here; they are not placeholder
handlers and must continue to be served by the Python backend until parity is
completed. C2B URL registration is implemented, but its callbacks must remain
directed to the Python service until the Go callback routes exist. D-07
reports, D-09 notifications, and D-10 reconciliation remain unimplemented;
this port does not infer their behavior.

Recommended next migration order:

1. Port payment intents, provider payment initiation/status, and webhook/C2B
   callback handling. Keep Daraja URL registration directed at Python until
   those callback routes are available in Go.
2. Complete API error/validation parity and add PostgreSQL integration tests
   for unique/idempotent financial operations,
   append-only triggers, atomic state changes, and double-entry invariants.
   The current automated suite has no PostgreSQL integration coverage, so
   database concurrency and transaction behavior still require verification.
3. Port statements;
   preserve the D-07/D-09/D-10 decision boundaries.
4. Complete route-by-route response/status contract tests, then run load tests
   against representative PostgreSQL data before cutover.

## Configuration

Required:

- `CHAMACORE_DATABASE_URL`: PostgreSQL URL (`postgres://` or `postgresql://`).
  SQLAlchemy's `postgresql+psycopg://` scheme is normalized to `postgresql://`.
- `CHAMACORE_JWT_SECRET_KEY`: at least 32 bytes. In production
  (`CHAMACORE_DEBUG=false`) the known development default is rejected.
- `CHAMACORE_CREDENTIAL_ENCRYPTION_KEY`: Base64 for a random 32-byte key.
  There is no built-in/default credential key. Preserve the previous key in
  `CHAMACORE_CREDENTIAL_ENCRYPTION_KEYS` during rotation so existing
  connections remain decryptable.

Optional:

- `CHAMACORE_DEBUG` (default `true`; set false in production)
- `CHAMACORE_LISTEN_ADDRESS` (default `:8000`)
- `CHAMACORE_JWT_EXPIRES_MINUTES` (default `120`)
- `CHAMACORE_REFRESH_TOKEN_EXPIRES_DAYS` (default `30`)
- `CHAMACORE_DB_MAX_CONNS` (default `32`)
- `CHAMACORE_DB_MIN_CONNS` (default `2`)
- `CHAMACORE_SHARE_UNIT_PRICE` (default `100.00`, positive decimal amount)
- `CHAMACORE_LOG_LEVEL` (`info` by default, `debug` supported)
- `CHAMACORE_CREDENTIAL_ENCRYPTION_KEY_VERSION` (default `1`; positive integer)
- `CHAMACORE_CREDENTIAL_ENCRYPTION_KEYS` (JSON map of prior version numbers to
  Base64-encoded 32-byte keys; e.g. `{"1":"<previous-base64-key>"}`)
- `CHAMACORE_PROVIDER_HTTP_TIMEOUT_SECONDS` (default `15`, range 1–120)
- `CHAMACORE_PAYMENT_VALIDATE_PER_MINUTE_LIMIT` (default `5`, range 1–100)
- `CHAMACORE_PUBLIC_BASE_URL` (default `http://localhost:8000`; must be HTTPS
  when debug mode is disabled)
- `CHAMACORE_API_V1_PREFIX` (default `/api/v1`)

Never commit runtime secrets. The API pool is sized per process; when scaling
replicas, ensure `replicas × DB_MAX_CONNS` fits PostgreSQL's connection budget
and consider PgBouncer. Stateless HTTP and DB-backed refresh sessions permit
horizontal API replication. Registered-account capacity is not evidence of
concurrency or throughput: establish those separately with representative
load tests and database sizing.

## Run and validate

From this directory:

```powershell
go mod download
go test ./...
go run ./cmd/chamacore
```

For existing data, first run `alembic upgrade head` from the Python backend
checkout using the same PostgreSQL database URL, then set the Go service
environment.
`/ready` returns 503 when PostgreSQL is unavailable. Use `/health` only as a
liveness check. The service does not run schema migrations itself.

The Go auth implementation verifies the Python service's Argon2id hashes and
legacy bcrypt hashes. Password changes create Argon2id hashes and revoke all
refresh sessions in a database transaction. Login currently accepts email,
member phone, or government ID identifiers, and rejects the system posting
account. Auth sessions are JWT HS256 plus SHA-256-digested opaque refresh
tokens. Each access token is bound to its refresh-session row, which is checked
on every authenticated request; logout, refresh-token revocation, password
changes, account deletion, and deactivation therefore invalidate existing
access tokens immediately. Tokens issued before session binding lack this
session identifier and require users to sign in again after deployment.

No 1-million-account capacity claim is made. One million registered rows is a
data-volume target; throughput, simultaneous sessions, tail latency, and
database connection/IO requirements remain unmeasured.

For maintainer orientation, verification gaps, and prioritized takeover work,
see [HANDOFF.md](HANDOFF.md).

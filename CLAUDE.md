# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
# Development
make run              # Start dev server with hot-reload (air)
make docker-up        # Start Postgres + Redis + app in Docker
make docker-down      # Stop containers
make docker-logs      # Follow container logs

# Build
make build            # Compile production binary to ./bin/latch-backend

# Testing & Linting
make test             # Run all tests with race detection
go test ./path/to/pkg -run TestFunctionName -race -count=1 -timeout 60s  # Single test
make lint             # Run golangci-lint (install: brew install golangci-lint)

# Database
make migrate-up                    # Apply pending migrations
make migrate-down                  # Rollback one migration (N= for N steps)
make migrate-create name=<name>    # Create new migration pair
make migrate-force V=<version>     # Force-set version (recover dirty state)
make sqlc                          # Regenerate DB code from SQL queries

# Setup
make install-tools    # Install air and sqlc
make tidy             # Tidy and verify go modules
```

## Architecture

Go REST API backend for a Stellar blockchain mobile wallet. Handles auth, encrypted credential backup, and recovery.

**Stack:** gin · pgx v5 + pgxpool · go-redis v9 · golang-jwt v5 · Resend API for email · golang-migrate · sqlc for type-safe DB code

**Layer flow:** `Handler → Service → Store (DB/Redis)`

### Endpoints

| Method | Path                        | Auth         | Purpose                                           |
| ------ | --------------------------- | ------------ | ------------------------------------------------- |
| GET    | `/health`                   | None         | DB + Redis liveness check                         |
| POST   | `/v1/auth/register`         | None         | Upsert user, send OTP email                       |
| POST   | `/v1/auth/verify`           | None         | Verify OTP → access + refresh tokens              |
| POST   | `/v1/auth/refresh`          | None         | Rotate refresh token → new access token           |
| POST   | `/v1/auth/logout`           | Bearer JWT   | Revoke refresh token                              |
| POST   | `/v1/backup`                | Bearer JWT   | Encrypt and store credential blob (upsert)        |
| PUT    | `/v1/backup`                | Bearer JWT   | Same upsert as POST                               |
| GET    | `/v1/backup`                | Bearer JWT   | Check whether a backup exists                     |
| POST   | `/v1/recovery/initiate`     | None         | Send recovery OTP (rate-limited per email)        |
| POST   | `/v1/recovery/verify`       | None         | Verify recovery OTP → short-lived recovery token  |
| GET    | `/v1/recovery/blob`         | Recovery JWT | Decrypt and return credential blob                |
| GET    | `/v1/prices`                | None         | Live prices for Stellar assets in any supported fiat currency (`currency` query param, default `usd`; Redis-cached per currency) |
| POST   | `/v1/prices/lookup`         | None         | Mainnet USD prices keyed by complete Stellar asset identity   |
| GET    | `/v1/history`               | Bearer JWT   | Transaction history for the authenticated user    |
| POST   | `/api/transaction/simulate` | None         | Simulate a Soroban transaction                    |
| POST   | `/v1/transaction/build-send` | Bearer JWT  | Build a user-paid send (wrapped in FeeForwarder `forward()`) for the phone to sign |
| POST   | `/v1/transaction/build-swap` | Bearer JWT  | Build a user-paid swap (wrapped in `forward()`) for the phone to sign |
| POST   | `/v1/on-ramp/moonpay/widget-url` | Bearer JWT | Mint a funding intent and return a signed MoonPay buy URL for it |
| GET    | `/v1/smart-account/rules`   | Bearer JWT   | The account's live context rules, with each policy's current settings read from chain |
| POST   | `/v1/smart-account/sessions` | Bearer JWT  | Build a session-key rule (one dApp, listed functions, expiry) for the owner to sign |
| POST/DELETE | `/v1/smart-account/sessions/:rule_id[/extend]` | Bearer JWT | Build a session's expiry change or revoke |
| POST   | `/v1/smart-account/allowances` | Bearer JWT | Build an allowance rule (one asset, limit per day/week/month, expiry) |
| PUT/POST/DELETE | `/v1/smart-account/allowances/:rule_id[/extend]` | Bearer JWT | Build an allowance's limit change, expiry change or revoke |
| POST   | `/v1/smart-account/rules/confirm` | Bearer JWT | Confirm a submitted rule change: re-read the tx and re-index the account from chain |

### Encryption (two-phase)

- **Phase 1:** Per-user AES-256 key stored in `user_encryption_keys` table
- **Phase 2:** Key derived from email + server pepper via PBKDF2 (activated by setting `SERVER_PEPPER` env var)

See [`docs/encryption.md`](docs/encryption.md) for full details, security model, and migration path.

### Key Directories

```
cmd/server/main.go          # Entry point; wires routes, services, middleware
cmd/migrate/main.go         # Migration CLI
internal/config/            # Env var loading and validation
internal/handler/           # HTTP handlers (auth, backup, recovery)
internal/service/           # Business logic: OTP, email, encryption, audit
internal/middleware/        # JWT auth, CORS, Redis-backed rate limiting
internal/store/             # pgxpool and redis-go initialization
internal/db/queries/        # SQL source files (input to sqlc)
internal/db/generated/      # Auto-generated type-safe code (do not edit)
migrations/                 # golang-migrate SQL files
references/latch-mobile/    # Primary client — React Native Expo wallet
references/freighter/       # Freighter browser extension (Yarn monorepo)
references/freighter-mobile/ # Freighter React Native wallet
```

### Database Schema

- `users` — email, timestamps
- `credential_backups` — encrypted blob + smart account address (one per user)
- `user_encryption_keys` — per-user AES-256 key (Phase 1)
- `refresh_tokens` — JWT refresh tokens with TTL
- `audit_log` — auth actions with email, IP, user agent

### Rate Limiting

- Per-IP: 300 req/min (general, global DoS backstop)
- Per-wallet: 100 req/min on authenticated routes (JWT subject; key `rl:sub:`) so users sharing one IP don't collide
- Per-email: 3 OTPs/hour, 3 recovery initiations/24h

### Web App + Chrome Extension Port

A phased effort is underway to port the Latch web app + Chrome extension's separate Next.js
`/api/*` backend (cookie-session auth, different response envelope) into this service, so it
stops maintaining its own database connection. New tables live in a dedicated `webapp` Postgres
schema; everything is additive to the mobile-serving code. See
[`docs/webapp-port.md`](docs/webapp-port.md) for the phase-by-phase plan, key decisions, and
current status.

## Reference Projects

These projects live in `references/` and must be consulted when designing or changing any API surface, auth flow, or data shape — the backend must stay compatible with how these clients consume it.

### latch-mobile (`references/latch-mobile/`)

The primary client. React Native + Expo 55, Bun package manager, Expo Router, Zustand + React Query, `@stellar/stellar-sdk` 15.

**Endpoints it calls against this backend:**
| Method | Path | Purpose |
|--------|------|---------|
| POST | `/v1/auth/register` | Send OTP to email |
| POST | `/v1/auth/verify` | Verify OTP → JWT tokens |
| POST | `/v1/auth/refresh` | Rotate refresh token |
| POST | `/v1/auth/logout` | Revoke refresh token |
| POST | `/v1/backup` | Upload encrypted credential blob |
| GET | `/v1/backup` | Check if backup exists |
| POST | `/v1/recovery/initiate` | Send recovery OTP |
| POST | `/v1/recovery/verify` | Verify recovery OTP → recovery token |
| GET | `/v1/recovery/blob` | Fetch encrypted backup blob (client decrypts locally with recovery password) |
| GET | `/v1/prices` | Live asset prices (XLM etc.; optional `currency` param, defaults to USD) |
| GET | `/v1/history` | Transaction history |

**Key client-side details to keep in mind:**

- Auth tokens are stored in `expo-secure-store`; auth/backup/recovery calls use a custom XHR-based `latchFetch` (in `src/api/latch-auth.ts`) with a built-in 401→refresh→retry cycle — not the Axios interceptor in `src/api/client.ts`
- The credential blob sent to `/v1/backup` is **pre-encrypted by the mobile client** (Argon2id key derivation + AES-256-GCM). The backend stores the opaque ciphertext and never decrypts it.
- Smart account users: BIP-44 index ≥ 0 for seed wallets, index = -1 for passkey wallets
- Android Soroban calls bypass Axios (raw XMLHttpRequest) due to OkHttp TLS incompatibility — keep `/api/transaction/*` responses simple and avoid chunked transfer encoding
- `BUNDLER_SECRET` is currently embedded in the mobile app (testnet only); the production path is for the backend to own the bundler keypair and sign outer transactions server-side

### freighter (`references/freighter/`)

Browser extension wallet (Chrome/Firefox/Safari). Yarn 4 monorepo with workspaces: `@shared/api`, `@shared/constants`, `@stellar/freighter-api` (published npm package), and the `extension/` popup + background service worker.

This project does **not** call latch-backend. Consult it when:

- Implementing Stellar transaction signing patterns compatible with Freighter's signing model
- Building features that users may also access via the Freighter browser extension
- Understanding the `@stellar/freighter-api` SDK that latch-mobile imports

### freighter-mobile (`references/freighter-mobile/`)

React Native 0.81 wallet with WalletConnect v2, Nativewind (Tailwind), Redux (ducks pattern), Sentry, and Amplitude analytics. Calls its own separate backend (`FREIGHTER_BACKEND_V1_URL` / `V2_URL`) — not latch-backend.

Consult it for:

- Patterns for account balance fetching, token metadata, and transaction history via Stellar Horizon/RPC
- WalletConnect session handling (`stellar_signXDR`, `stellar_signMessage`)
- Blockaid transaction validation integration
- Redux ducks patterns and `src/services/backend.ts` as a reference for API service layering

### stellar-dev-skill (`references/stellar-dev-skill/`)

Modular AI skill documentation covering Soroban smart contracts, Stellar SDKs, SEP/CAP standards, and ecosystem tooling. Read `skill/SKILL.md` as a quick-reference index; individual topic files cover Soroban Rust SDK, ZK proofs, security checklists, and common pitfalls.

## Rules

@.claude/rules/principles.md
@.claude/rules/golang.md
@.claude/rules/security.md
@.claude/rules/api-conventions.md

## Generated Code

After modifying any file in `internal/db/queries/`, run `make sqlc` to regenerate `internal/db/generated/`. Never edit generated files directly.

## Environment Variables

`.env.example` is gitignored, so it isn't in the repo: create `.env` from the variables listed here (every variable and its default is in `internal/config/config.go`). Key variables:

- `DATABASE_URL`, `REDIS_URL`
- `JWT_SECRET`, `ACCESS_TOKEN_TTL_MIN`, `REFRESH_TOKEN_TTL_DAY`
- `RESEND_API_KEY`, `EMAIL_FROM_ADDR`
- `SERVER_PEPPER` — empty until Phase 2 encryption migration is complete
- `ENCRYPTION_MASTER_KEY` — currently unused; required by config but not consumed by any service

### Retention / GC

A background sweep (`internal/service/cleanup_service.go`, scheduled in `cmd/server/main.go`) bounds growth of the multisig tables. All optional; sane defaults bake in.

- `CLEANUP_ENABLED` — run the sweep (default `true`)
- `CLEANUP_INTERVAL_MIN` — minutes between sweeps (default `60`)
- `COSIGN_RETENTION_HOURS` — grace kept past a cosign request's `expires_at` before it (and its cascaded signatures) is deleted (default `24`)
- `WCK_BUNDLE_RETENTION_DAYS` — delete WCK bundles untouched this long; `0` disables (default `180`)
- `WALLET_MEMBERSHIP_RETENTION_DAYS` — delete membership rows older than this; `0` disables (default `180`)

### latch-relayer integration

latch-relayer exposes four endpoints: `POST /intents`, `PATCH /intents/{memo_id}`, `GET /deposit/status/{memo_id}`, and `GET /health` (plus `GET /metrics`). There is no `/register` endpoint.

**Mobile funding path.** `AccountService` mints a funding intent via `RelayerService.CreateIntent` (`POST {RELAYER_URL}/intents`), which returns the `memo_id` and `pool_address` a deposit must carry. `smart_account_registrations` records which user owns which smart account address — ownership only; it does not store memo or pool values. `POST /intents` is deliberately **not** idempotent: every call mints a new, TTL-bound intent.

Each latch-api deployment talks to the one latch-relayer deployment bound to its own network (`RELAYER_URL`). Never point a deployment at the other network's relayer: the pool keypair exists on both networks, so it would hand back an address nothing is watching.

**Web app on-ramp path.** `OnRampService` calls the same `POST /intents` and adopts the returned `memo_id` and `pool_address` rather than minting its own. The relayer is the sole allocator of deposit references: a reference it did not issue is one it cannot match, and the deposit is swept to the recovery address instead of credited. Registration is synchronous and fails closed with a 503 — there is no retry sweep.

- `RELAYER_URL` — base URL of `latch-relayer`; empty disables registration entirely, logged not fatal (default unset)
- `RELAYER_API_KEY` — shared secret sent as `Authorization: Bearer <key>` on every relayer call; must match the relayer deployment's own `RELAYER_API_KEY` (≥32 chars, which the relayer enforces at startup). Unset means every call comes back 401, surfaced as a 503 (default unset)
- `RELAYER_TIMEOUT_SEC` — HTTP timeout for relayer calls (default `25`; must clear the relayer's ~14s cold start and stay under the global 30s request timeout)
- `ONRAMP_RELAYER_TIMEOUT_SEC` — tighter budget for the relayer call made while building an on-ramp session (default `8`). Shorter than `RELAYER_TIMEOUT_SEC` because the on-ramp calls a provider afterwards and both must fit the global 30s request timeout
- `ONRAMP_INTENT_TTL_SEC` — how long the relayer keeps an on-ramp intent alive (default `604800`, 7 days). Must cover the slowest settlement path: the relayer's own default is one hour, and its forwarder sweeps late deposits to recovery, so an hour would strand every bank-funded purchase

### latch-relayer-gasless integration (issue #110)

The bundler is a single Stellar account, so it can source one pending transaction at a time and concurrent submissions collided with `tx_bad_seq`. Sponsored transactions now go to `latch-relayer-gasless` (`POST /gasless/submit`, mode `sponsored`), which sources each on one of its channel accounts and pays the fee by fee-bump: wallet creation (factory `create_account`, in `SmartAccountService.Deploy`) and single calls to a wallet's `add_context_rule`, `remove_context_rule`, `add_signer`, `remove_signer`, `add_policy`, `remove_policy`, `update_context_rule_valid_until` or `update_context_rule_name`, and to the threshold and spending-limit policies' `set_threshold` / `set_spending_limit` naming that wallet (in `submitWithBundler` / `SubmitBatchAuthEntries`). latch-api still runs its own enforce-mode simulation before handing a call off. The list in `internal/service/webapp/gasless.go` must match the gasless deployment's `SPONSORED_CALLS`. **User-paid (phase B):** build-send and build-swap (web `/api/transaction/*`, mobile `/v1/transaction/*`) wrap the action in FeeForwarder `forward()` (`internal/service/webapp/gasless_forward.go`): the fee token is XLM if the wallet covers the quoted max fee plus what the action spends in XLM, else USDC, else `insufficient_fee_balance`; each auth context gets its own rule id (forward → the signer's rule covering FeeForwarder, the rest → the asset's), embedded in the returned entry; a signer no rule lets authorize the FeeForwarder is refused (`fee_rule_not_found`). Submit routes any `forward()` on the gasless FeeForwarder to mode `forward` without latch-api's own simulation (the executor's auth only exists once the relayer signs); a refusal re-reads the fee balance to answer `insufficient_fee_balance` vs `fee_quote_stale`. Multisig execute and multi-op batches (device pairing) are still bundler-sourced. There is no bundler fallback: an unconfigured or unavailable gasless service answers 503, a sponsorship cap 429. The request id is a hash of the call and its auth entries, so a retried request returns the first outcome and is never paid twice. See [`docs/gasless-integration-plan.md`](docs/gasless-integration-plan.md).

- `GASLESS_URL` — base URL of `latch-relayer-gasless`; empty makes the sponsored flows answer 503 (default unset)
- `GASLESS_API_KEY` — sent as `Authorization: Bearer <key>`; must match the gasless deployment's `RELAYER_API_KEY` (default unset)
- `GASLESS_TIMEOUT_SEC` — budget for one submission, including waiting for its outcome (default `25`; stays under the global 30s request timeout)

WCK-bundle and membership retention default high on purpose — they're discovery/bootstrap state a slow-to-join member still needs; set to `0` to disable that sweep entirely. The cosign sweep is the high-churn one that matters.

### Context rules (policy registry + rule index)

Context rules on chain are the source of truth; `webapp.context_rules` is an index of them for the accounts latch-api serves. `ContextRuleIndexer.IndexAccount` (`internal/service/webapp/context_rule_index.go`) re-reads an account's rules and rewrites its rows in one transaction, marking rules no longer on chain `removed` only after a complete, non-empty read. It runs after every `SmartAccountService.Deploy` (in the background), from the event sync below, and from `go run ./cmd/backfill-context-rules` (run once per network after migration 000034; idempotent). The sync (`ContextRuleSync`) follows `context_rule_*`, `signer_*` and `policy_*` events and re-indexes each affected known account. One instance sweeps at a time (Postgres advisory lock `727001`, held on one connection for the sweep). An account whose re-index fails goes to `webapp.context_rule_sync_retry` and the cursor (`webapp.context_rule_sync`) still advances; later sweeps retry 20 at a time and drop an account (logged at Error: run the backfill for it) after 5 failures. A cursor past the RPC's event retention is reset to the latest ledger and every known account is queued into the retry set. A full page of events is followed by cursor paging (up to 10 pages a sweep). With no cursor yet it starts at the latest ledger; history before that is the backfill's job. Each index write is stamped with the ledger read just before its chain read (`webapp.context_rule_accounts.indexed_ledger`, locked in the write transaction), and a read older than the stored stamp is dropped, so concurrent deploy/confirm/sync re-indexes can't leave stale rows (migration 000035).

Policy addresses feed `PolicyRegistry`, which classifies a rule's policies (and so its `purpose`); an unset one is simply unknown. Each must be a contract address and no two may share one, or startup fails.

- `THRESHOLD_POLICY_ADDRESS`, `WEIGHTED_THRESHOLD_POLICY_ADDRESS`, `SESSION_POLICY_ADDRESS`, `SPENDING_LIMIT_POLICY_ADDRESS` — deployed policy contracts for this network (default unset)
- `CONTEXT_RULE_FEATURES_ENABLED` — this deployment offers sessions, allowances and multisig signer/threshold changes (default `true`). On mainnet that requires `SESSION_POLICY_ADDRESS`, `SPENDING_LIMIT_POLICY_ADDRESS` and `THRESHOLD_POLICY_ADDRESS`, or startup fails; launching without them takes an explicit `false`
- `CONTEXT_RULE_SYNC_ENABLED` — run the event sync, and with it the multisig reconcile below (default `true`)
- `CONTEXT_RULE_SYNC_INTERVAL_SEC` — seconds between sync sweeps (default `60`)

The backfill also logs every account whose Default rule has several signers and no policy: such a rule needs all of its signers, which an owner who added a second key rarely meant. Review those with each owner; nothing is changed on chain.

**Sessions and allowances** (`RuleAdminService`, `internal/service/webapp/rule_admin_service.go`; mobile `/v1/smart-account/…`, web `/api/smart-account/…`). Each build returns a transaction the owner signs with their admin rule: a live, policy-free Default rule whose only signer is the caller (a policy-free rule needs every signer, so a shared one can't be satisfied alone). The client submits it through the existing submit routes and calls `…/rules/confirm`, which re-reads the transaction from chain, checks it was a rule or policy change on that account, and re-indexes the account; it never trusts the client's account of the change. Sessions and allowances are scoped to one contract, which may not be the account, a policy, a verifier, the factory or the FeeForwarder. Revoke and extend only touch rules carrying a session or spending-limit policy, never the admin rule. A feature whose policy address is unset answers 503 `POLICY_NOT_AVAILABLE`. Each caller must own the account: mobile checks the JWT subject against `smart_account_registrations` (a wallet-scope token must be the account itself) and answers 404 otherwise; web requires `callerCredentialId` proved in the session and a signer of the account (a passkey signer must be that credential's key), or for a delegated caller only that latch-api serves the account. A new session or allowance build holds Redis key `rule-intent:{account}:{kind}:{target}:{key}` for 5 minutes, so a retried build while the first may be landing answers 409 `RULE_CHANGE_PENDING` (Redis down allows the build); confirm clears it. An already-configured answer carries `expiry_differs` when the existing rule expires more than an hour from the requested duration. Confirm records the creating/removing tx hash on the rule row and audits a session or allowance add/remove as `session_created`, `session_revoked`, `allowance_created` or `allowance_revoked`.

**Rule selection.** Every signing path picks its rule with `ContextRulesService.SelectRule`: a CallContract rule for the target over a Default one, which must list the signer, be live past the expiry margin, and carry only policies that let this signer make this call (a session only for its own key and listed functions, a spending limit only for its key's `transfer`, a threshold only at 1, nothing weighted or unknown). There is no fallback to rule 0: no qualifying rule answers `NO_USABLE_RULE`. Smart-account contract errors in simulation are decoded (`Error(Contract, #N)`, `contract_errors.go`): 3000 `CONTEXT_RULE_NOT_FOUND`, 3002/3016 `RULES_CHANGED` (409, after re-indexing the account), 3005 `RULE_EXPIRY_INVALID`, 3007/3009 `RULE_EXISTS`, 3010/3011 `RULE_LIMIT_REACHED`, 3004/3015 `VALIDATION_ERROR`.

**Owner pays.** Latch never pays for a transaction a session or allowance key authorized: both submit paths read the rules named in each signed auth entry and refuse with 403 `KEY_MUST_PAY_OWN_FEES`. Those keys' transactions are submitted and paid for outside Latch.

**Multisig changes** (web `POST /api/multisig/proposals`, kinds `set_threshold`, `add_signer`, `remove_signer`) change one thing at a time: a signer change keeps the threshold, and removing a signer is refused while the rest couldn't meet it. A change to both signers and threshold isn't offered until the contracts ship one call for it (a transaction calls one contract; signers live on the account, the threshold on its policy). Member and threshold rows are updated, and the account re-indexed, once the execute lands. If it is still pending, or the row update fails, execute still answers 200 with `membersPending: true`, the proposal is flagged `members_pending`, and `ReconcilePendingRuleChanges` (run after each sync sweep) applies it once the transaction succeeds, clears it if it failed, and leaves it to an operator (Error log) if it isn't found within 24 hours. Executes are audited as `threshold_updated`, `rule_signer_added` or `rule_signer_removed`.

- `SESSION_TARGET_ALLOWLIST` — comma-separated contracts a session may target; empty allows any contract that passes the checks above (set it on mainnet; default unset)
- `RULE_MIN_DURATION_SEC`, `RULE_MAX_DURATION_SEC` — bounds on a session's or allowance's lifetime (defaults `600` and `2592000`, 30 days)

A sponsored call is only sponsored for the wallet that authorizes it: a call naming one wallet with auth for another is refused (`ErrSponsoredWalletMismatch`, 400). The mobile relay's `BUNDLER_ALLOWED_CONTRACTS` can't name wallets, so it lets sponsored rule changes through (`IsSponsoredRuleChange`).

Metrics: `context_rule_selection_failures_total{reason}`, `context_rule_contract_errors_total{code}`, `context_rule_sync_reindexed_total`, `context_rule_sync_failures_total`, `context_rule_sync_last_success_timestamp_seconds`, `context_rule_scan_cap_hits_total`, `sponsored_admin_calls_total{function}`; alerts in `monitoring/alerts.yml`.

The gasless deployment's `SPONSORED_CALLS` must also list, on both networks: `wallet:remove_signer`, `wallet:add_policy`, `wallet:remove_policy`, `wallet:update_context_rule_valid_until`, `wallet:update_context_rule_name`, `<THRESHOLD_POLICY_ADDRESS>:set_threshold` and `<SPENDING_LIMIT_POLICY_ADDRESS>:set_spending_limit`. Ship that change with this release, or those builds come back refused.

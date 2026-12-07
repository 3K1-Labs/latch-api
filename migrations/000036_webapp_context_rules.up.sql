-- Index of each smart account's on-chain context rules, so rule lookups
-- don't depend on probing ids one RPC call at a time (ids are never reused,
-- and a chain scan can't see past its 64-id cap). The chain is the source of
-- truth: rows are written from chain reads on account creation, by the
-- background sync that follows rule events, and by the backfill command.
--
-- No network column: each deployment serves one network.
--
-- This was first numbered 000034, which staging had already used for
-- 000034_repair_network_column_drift, so databases migrated from staging
-- skipped it. IF NOT EXISTS keeps it a no-op where the old 000034 did run.
--
-- rule_id and valid_until_ledger are on-chain u32 values, stored as BIGINT
-- so the full u32 range fits. rule_id is NULL only for a pending row (a
-- built-but-unconfirmed add_context_rule), which is why uniqueness is a
-- partial index.
CREATE TABLE IF NOT EXISTS webapp.context_rules (
  id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  smart_account_address VARCHAR(56) NOT NULL,
  rule_id               BIGINT,
  purpose               TEXT NOT NULL CHECK (purpose IN
                          ('admin', 'backup', 'send', 'swap', 'session', 'allowance', 'multisig', 'unknown')),
  scope_kind            TEXT NOT NULL CHECK (scope_kind IN ('default', 'call_contract', 'create_contract')),
  scope_target          TEXT,
  name                  TEXT NOT NULL,
  valid_until_ledger    BIGINT,
  signers               JSONB NOT NULL,
  policies              JSONB NOT NULL,
  status                TEXT NOT NULL CHECK (status IN ('pending', 'active', 'removed')),
  created_tx_hash       TEXT,
  removed_tx_hash       TEXT,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_webapp_context_rules_account_rule
  ON webapp.context_rules (smart_account_address, rule_id)
  WHERE rule_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_webapp_context_rules_account_status
  ON webapp.context_rules (smart_account_address, status);

-- Single-row cursor for the rule-event sync: the last ledger whose events
-- have been applied. Deleting the row makes the next sweep start from the
-- latest ledger (run the backfill to cover anything skipped).
CREATE TABLE IF NOT EXISTS webapp.context_rule_sync (
  id          BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
  last_ledger BIGINT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

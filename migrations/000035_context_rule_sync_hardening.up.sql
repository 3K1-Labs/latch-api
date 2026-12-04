-- Accounts whose re-index failed during a rule-event sweep. The sweep's
-- cursor advances past them; later sweeps retry each until it succeeds or
-- runs out of attempts.
CREATE TABLE webapp.context_rule_sync_retry (
  smart_account_address TEXT PRIMARY KEY,
  attempts              INT NOT NULL DEFAULT 1,
  last_error            TEXT NOT NULL DEFAULT '',
  created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- The ledger each account's index was last read at. A re-index whose chain
-- read is older than this is dropped, so a slow, stale read can't overwrite
-- a newer one.
CREATE TABLE webapp.context_rule_accounts (
  smart_account_address TEXT PRIMARY KEY,
  indexed_ledger        BIGINT NOT NULL,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- An executed signer/threshold proposal whose member and threshold rows
-- haven't been updated yet: its transaction was still pending, or the row
-- update failed. A background reconciler applies it once the transaction
-- has landed. members_pending_at (unix ms) is when it was flagged, so the
-- reconciler's give-up window runs from execute, not from proposal creation.
ALTER TABLE webapp.multisig_proposals
  ADD COLUMN members_pending BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN members_pending_at BIGINT;

CREATE INDEX idx_webapp_multisig_proposals_members_pending
  ON webapp.multisig_proposals (created_at) WHERE members_pending;

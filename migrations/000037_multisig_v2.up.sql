-- The shared multisig service used by both apps (00-MULTISIG_SPEC §13):
-- /api/multisig/v2 for the extension (cookie session) and /v1/multisig for
-- mobile (JWT). Access is by proved signer key, never by user id. The chain
-- is the source of truth for owners and threshold; these tables only
-- coordinate.
CREATE SCHEMA IF NOT EXISTS msig;

-- A key-proof challenge (spec §6). One use, five minutes, bound to the
-- session and to everything in the signed message.
CREATE TABLE msig.signer_nonces (
  nonce_hex    TEXT PRIMARY KEY,
  session_kind TEXT NOT NULL CHECK (session_kind IN ('webapp', 'mobile')),
  session_ref  TEXT NOT NULL,
  signer       TEXT NOT NULL, -- the signer key, or "webauthn:discoverable"
  network      TEXT NOT NULL,
  purpose      TEXT NOT NULL CHECK (purpose IN ('session', 'join', 'deploy')),
  context_id   TEXT NOT NULL DEFAULT '',
  expires_at   BIGINT NOT NULL,
  consumed_at  BIGINT
);
CREATE INDEX idx_msig_signer_nonces_expires ON msig.signer_nonces (expires_at);

-- Keys a session has proved. Access to a wallet also needs the key to be a
-- current on-chain owner, checked on every request.
CREATE TABLE msig.proved_signers (
  session_kind TEXT   NOT NULL CHECK (session_kind IN ('webapp', 'mobile')),
  session_ref  TEXT   NOT NULL,
  signer_key   TEXT   NOT NULL,
  proved_at    BIGINT NOT NULL,
  expires_at   BIGINT NOT NULL,
  PRIMARY KEY (session_kind, session_ref, signer_key)
);
CREATE INDEX idx_msig_proved_signers_key ON msig.proved_signers (signer_key);

-- Passkeys seen in a valid proof, so a passkey with no personal wallet can
-- sign in on a new device (spec §6.1, §7.2).
CREATE TABLE msig.passkeys (
  credential_id TEXT PRIMARY KEY, -- base64url, no padding
  key_data_hex  TEXT NOT NULL,
  created_at    BIGINT NOT NULL
);

-- Every signer on every indexed rule, searchable by owner (backend guide B3).
-- Written by ContextRuleIndexer in the same transaction as context_rules.
CREATE TABLE msig.wallet_signers (
  smart_account_address VARCHAR(56) NOT NULL,
  rule_id               BIGINT      NOT NULL,
  signer_key            TEXT        NOT NULL,
  credential_id         TEXT,
  is_default_rule       BOOLEAN     NOT NULL,
  indexed_ledger        BIGINT      NOT NULL,
  PRIMARY KEY (smart_account_address, rule_id, signer_key)
);
CREATE INDEX idx_msig_wallet_signers_key ON msig.wallet_signers (signer_key) WHERE is_default_rule;
CREATE INDEX idx_msig_wallet_signers_credential ON msig.wallet_signers (credential_id) WHERE credential_id IS NOT NULL;

-- Multisig wallets: a Default rule with 2+ owners and the threshold policy.
CREATE TABLE msig.wallets (
  address         VARCHAR(56) PRIMARY KEY,
  threshold       INTEGER,
  default_rule_id BIGINT,
  name            TEXT,
  salt_hex        TEXT, -- known only for wallets deployed through a draft
  indexed_ledger  BIGINT NOT NULL DEFAULT 0,
  created_at      BIGINT,
  updated_at      BIGINT NOT NULL
);

CREATE TABLE msig.owner_labels (
  address    VARCHAR(56) NOT NULL,
  signer_key TEXT NOT NULL,
  label      TEXT NOT NULL,
  PRIMARY KEY (address, signer_key)
);

-- An owner's private name for a wallet, visible only to that owner.
CREATE TABLE msig.nicknames (
  address    VARCHAR(56) NOT NULL,
  signer_key TEXT NOT NULL,
  nickname   TEXT NOT NULL,
  PRIMARY KEY (address, signer_key)
);

CREATE TABLE msig.drafts (
  id                 UUID PRIMARY KEY,
  name               TEXT NOT NULL,
  network            TEXT NOT NULL,
  status             TEXT NOT NULL CHECK (status IN ('collecting', 'locked', 'deploying', 'deployed', 'cancelled', 'expired')),
  creator_signer_key TEXT NOT NULL,
  threshold          INTEGER,
  salt_hex           TEXT,
  config_hash        TEXT,
  predicted_address  VARCHAR(56),
  address            VARCHAR(56),
  deploy_error       TEXT,
  created_at         BIGINT NOT NULL,
  updated_at         BIGINT NOT NULL,
  expires_at         BIGINT NOT NULL
);
CREATE INDEX idx_msig_drafts_deploying ON msig.drafts (status) WHERE status = 'deploying';

CREATE TABLE msig.draft_owners (
  draft_id   UUID NOT NULL REFERENCES msig.drafts(id) ON DELETE CASCADE,
  signer_key TEXT NOT NULL,
  label      TEXT,
  joined_at  BIGINT NOT NULL,
  PRIMARY KEY (draft_id, signer_key)
);
CREATE INDEX idx_msig_draft_owners_key ON msig.draft_owners (signer_key);

-- Draft invites and owner invites (adding an owner to a deployed wallet).
-- Only a hash of the token is stored.
CREATE TABLE msig.invites (
  id                  UUID PRIMARY KEY,
  type                TEXT NOT NULL CHECK (type IN ('draft', 'owner')),
  draft_id            UUID REFERENCES msig.drafts(id) ON DELETE CASCADE,
  wallet_address      VARCHAR(56),
  token_hash          TEXT NOT NULL UNIQUE,
  label               TEXT,
  invited_by          TEXT NOT NULL,
  status              TEXT NOT NULL CHECK (status IN ('open', 'used', 'revoked')),
  expires_at          BIGINT NOT NULL,
  used_by_signer_key  TEXT,
  used_at             BIGINT,
  created_at          BIGINT NOT NULL,
  CHECK ((type = 'draft' AND draft_id IS NOT NULL) OR (type = 'owner' AND wallet_address IS NOT NULL))
);
CREATE INDEX idx_msig_invites_draft ON msig.invites (draft_id);
CREATE INDEX idx_msig_invites_wallet ON msig.invites (wallet_address);

-- A proposal never changes after creation: tx, entries and digest are fixed.
CREATE TABLE msig.proposals (
  id                      UUID PRIMARY KEY,
  wallet_address          VARCHAR(56) NOT NULL,
  network                 TEXT NOT NULL,
  status                  TEXT NOT NULL CHECK (status IN ('pending', 'ready', 'submitting', 'executed', 'failed', 'rejected', 'cancelled', 'expired')),
  operation_json          JSONB NOT NULL,
  created_by              TEXT NOT NULL,
  threshold               INTEGER NOT NULL,
  tx_xdr                  TEXT NOT NULL,
  auth_entries_json       JSONB NOT NULL,
  wallet_auth_entry_index INTEGER NOT NULL,
  context_rule_ids_json   JSONB NOT NULL,
  auth_digest_hex         TEXT NOT NULL,
  valid_until_ledger      BIGINT NOT NULL,
  replaces_proposal_id    UUID,
  tx_hash                 TEXT,
  failure_reason          TEXT,
  submit_started_at       BIGINT,
  created_at              BIGINT NOT NULL,
  updated_at              BIGINT NOT NULL
);
CREATE INDEX idx_msig_proposals_wallet ON msig.proposals (wallet_address, created_at DESC);

CREATE TABLE msig.approvals (
  proposal_id            UUID NOT NULL REFERENCES msig.proposals(id) ON DELETE CASCADE,
  signer_key             TEXT NOT NULL,
  kind                   TEXT NOT NULL CHECK (kind IN ('webauthn', 'ed25519', 'delegated')),
  -- webauthn: WebAuthnSigData XDR hex. ed25519: the 64-byte signature hex.
  signature_hex          TEXT,
  delegated_template_xdr TEXT,
  delegated_signed_entry TEXT,
  approved_at            BIGINT, -- NULL until complete
  PRIMARY KEY (proposal_id, signer_key)
);

CREATE TABLE msig.rejections (
  proposal_id UUID NOT NULL REFERENCES msig.proposals(id) ON DELETE CASCADE,
  signer_key  TEXT NOT NULL,
  rejected_at BIGINT NOT NULL,
  PRIMARY KEY (proposal_id, signer_key)
);

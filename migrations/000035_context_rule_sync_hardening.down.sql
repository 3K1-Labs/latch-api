DROP INDEX IF EXISTS webapp.idx_webapp_multisig_proposals_members_pending;
ALTER TABLE webapp.multisig_proposals DROP COLUMN IF EXISTS members_pending_at;
ALTER TABLE webapp.multisig_proposals DROP COLUMN IF EXISTS members_pending;
DROP TABLE IF EXISTS webapp.context_rule_accounts;
DROP TABLE IF EXISTS webapp.context_rule_sync_retry;

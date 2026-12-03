-- name: UpsertActiveContextRule :exec
-- Records a rule as read from chain. A purpose already set to something
-- specific (e.g. by the flow that created the rule) is kept; only 'unknown'
-- is replaced by what the chain read infers.
INSERT INTO webapp.context_rules (
  smart_account_address, rule_id, purpose, scope_kind, scope_target, name,
  valid_until_ledger, signers, policies, status
) VALUES (
  $1, $2, $3, $4, $5, $6, $7, $8, $9, 'active'
)
ON CONFLICT (smart_account_address, rule_id) WHERE rule_id IS NOT NULL DO UPDATE SET
  purpose            = CASE WHEN webapp.context_rules.purpose = 'unknown'
                            THEN EXCLUDED.purpose ELSE webapp.context_rules.purpose END,
  scope_kind         = EXCLUDED.scope_kind,
  scope_target       = EXCLUDED.scope_target,
  name               = EXCLUDED.name,
  valid_until_ledger = EXCLUDED.valid_until_ledger,
  signers            = EXCLUDED.signers,
  policies           = EXCLUDED.policies,
  status             = 'active',
  updated_at         = NOW();

-- name: MarkAccountContextRulesRemoved :exec
-- First half of a re-index, run in the same transaction as the upserts of
-- the rules still live on chain (which set them back to active). Rule ids
-- are never reused, so a rule left removed never comes back.
UPDATE webapp.context_rules
SET status = 'removed', updated_at = NOW()
WHERE smart_account_address = $1 AND status = 'active' AND rule_id IS NOT NULL;

-- name: IsKnownSmartAccount :one
-- Whether latch-api serves this smart account: it is already indexed, or one
-- of the account tables records it.
SELECT EXISTS (SELECT 1 FROM webapp.context_rules cr WHERE cr.smart_account_address = sqlc.arg(address)::TEXT)
    OR EXISTS (SELECT 1 FROM smart_account_registrations r WHERE r.smart_account_address = sqlc.arg(address)::TEXT)
    OR EXISTS (SELECT 1 FROM webapp.smart_accounts s WHERE s.smart_account_address = sqlc.arg(address)::TEXT AND s.deployed = 1)
    OR EXISTS (SELECT 1 FROM webapp.multisig_accounts m WHERE m.smart_account_address = sqlc.arg(address)::TEXT);

-- name: ListKnownSmartAccounts :many
-- Every smart account latch-api knows of, for the backfill.
SELECT smart_account_address::TEXT AS smart_account_address FROM smart_account_registrations
UNION
SELECT smart_account_address::TEXT FROM webapp.smart_accounts WHERE deployed = 1
UNION
SELECT smart_account_address::TEXT FROM webapp.multisig_accounts
UNION
SELECT smart_account_address::TEXT FROM webapp.context_rules
ORDER BY 1;

-- name: ListBackupSignerRuleIDs :many
SELECT context_rule_id::BIGINT AS context_rule_id FROM webapp.account_signers
WHERE smart_account_address = $1 AND context_rule_id IS NOT NULL;

-- name: GetContextRuleSyncLedger :one
SELECT last_ledger FROM webapp.context_rule_sync WHERE id;

-- name: SetContextRuleSyncLedger :exec
INSERT INTO webapp.context_rule_sync (id, last_ledger) VALUES (TRUE, $1)
ON CONFLICT (id) DO UPDATE SET last_ledger = EXCLUDED.last_ledger, updated_at = NOW();

-- name: ListActiveContextRules :many
SELECT * FROM webapp.context_rules
WHERE smart_account_address = $1 AND status = 'active'
ORDER BY rule_id;

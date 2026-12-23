-- Shared multisig service (migration 000037). See msig_*.go.

-- name: MsigInsertNonce :exec
INSERT INTO msig.signer_nonces (nonce_hex, session_kind, session_ref, signer, network, purpose, context_id, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: MsigConsumeNonce :one
UPDATE msig.signer_nonces SET consumed_at = sqlc.arg(now)::bigint
WHERE nonce_hex = sqlc.arg(nonce_hex) AND consumed_at IS NULL AND expires_at > sqlc.arg(now)
RETURNING *;

-- name: MsigDeleteOldNonces :exec
DELETE FROM msig.signer_nonces WHERE expires_at < $1;

-- name: MsigUpsertProvedSigner :exec
INSERT INTO msig.proved_signers (session_kind, session_ref, signer_key, proved_at, expires_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (session_kind, session_ref, signer_key)
DO UPDATE SET proved_at = EXCLUDED.proved_at, expires_at = EXCLUDED.expires_at;

-- name: MsigListProvedSigners :many
SELECT signer_key, expires_at FROM msig.proved_signers
WHERE session_kind = $1 AND session_ref = $2 AND expires_at > $3
ORDER BY signer_key;

-- name: MsigDeleteProvedSigners :exec
DELETE FROM msig.proved_signers WHERE session_kind = $1 AND session_ref = $2;

-- name: MsigUpsertPasskey :exec
INSERT INTO msig.passkeys (credential_id, key_data_hex, created_at) VALUES ($1, $2, $3)
ON CONFLICT (credential_id) DO NOTHING;

-- name: MsigPasskeyKeysByCredential :many
SELECT key_data_hex FROM msig.passkeys WHERE credential_id = sqlc.arg(cred)::text
UNION
SELECT substring(signer_key FROM 10)::text AS key_data_hex FROM msig.wallet_signers
WHERE credential_id = sqlc.arg(cred)::text AND signer_key LIKE 'webauthn:%'
UNION
SELECT key_data_hex FROM passkey_credentials WHERE credential_id = sqlc.arg(cred)::text
UNION
SELECT encode(p256_raw_public_key || credential_id_bytes, 'hex')::text AS key_data_hex
FROM webapp.webauthn_credentials
WHERE credential_id = sqlc.arg(cred)::text AND p256_raw_public_key IS NOT NULL;

-- name: MsigDeleteWalletSigners :exec
DELETE FROM msig.wallet_signers WHERE smart_account_address = $1;

-- name: MsigInsertWalletSigner :exec
INSERT INTO msig.wallet_signers (smart_account_address, rule_id, signer_key, credential_id, is_default_rule, indexed_ledger)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (smart_account_address, rule_id, signer_key) DO UPDATE
SET credential_id = EXCLUDED.credential_id, is_default_rule = EXCLUDED.is_default_rule, indexed_ledger = EXCLUDED.indexed_ledger;

-- name: MsigWalletAddressesForSignerKeys :many
SELECT DISTINCT ws.smart_account_address FROM msig.wallet_signers ws
JOIN msig.wallets w ON w.address = ws.smart_account_address AND w.threshold IS NOT NULL
WHERE ws.is_default_rule AND ws.signer_key = ANY(string_to_array(sqlc.arg(signer_keys)::text, ','));

-- name: MsigDefaultSignersForWallets :many
SELECT smart_account_address, signer_key, credential_id FROM msig.wallet_signers
WHERE is_default_rule AND smart_account_address = ANY(string_to_array(sqlc.arg(addresses)::text, ','))
ORDER BY smart_account_address, signer_key;

-- name: MsigUpsertWalletChainState :exec
INSERT INTO msig.wallets (address, threshold, default_rule_id, indexed_ledger, updated_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (address) DO UPDATE
SET threshold = EXCLUDED.threshold, default_rule_id = EXCLUDED.default_rule_id,
    indexed_ledger = EXCLUDED.indexed_ledger, updated_at = EXCLUDED.updated_at
WHERE msig.wallets.indexed_ledger <= EXCLUDED.indexed_ledger;

-- name: MsigClearWalletThreshold :exec
UPDATE msig.wallets SET threshold = NULL, updated_at = $2 WHERE address = $1;

-- name: MsigRecordDeployedWallet :exec
INSERT INTO msig.wallets (address, name, salt_hex, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (address) DO UPDATE
SET name = COALESCE(msig.wallets.name, EXCLUDED.name),
    salt_hex = COALESCE(msig.wallets.salt_hex, EXCLUDED.salt_hex),
    created_at = COALESCE(msig.wallets.created_at, EXCLUDED.created_at);

-- name: MsigGetWallet :one
SELECT * FROM msig.wallets WHERE address = $1;

-- name: MsigListWallets :many
SELECT * FROM msig.wallets WHERE address = ANY(string_to_array(sqlc.arg(addresses)::text, ','));

-- name: MsigSetWalletName :exec
UPDATE msig.wallets SET name = $2, updated_at = $3 WHERE address = $1;

-- name: MsigUpsertOwnerLabel :exec
INSERT INTO msig.owner_labels (address, signer_key, label) VALUES ($1, $2, $3)
ON CONFLICT (address, signer_key) DO UPDATE SET label = EXCLUDED.label;

-- name: MsigListOwnerLabels :many
SELECT signer_key, label FROM msig.owner_labels WHERE address = $1;

-- name: MsigUpsertNickname :exec
INSERT INTO msig.nicknames (address, signer_key, nickname) VALUES ($1, $2, $3)
ON CONFLICT (address, signer_key) DO UPDATE SET nickname = EXCLUDED.nickname;

-- name: MsigNicknameFor :one
SELECT nickname FROM msig.nicknames
WHERE address = $1 AND signer_key = ANY(string_to_array(sqlc.arg(signer_keys)::text, ','))
ORDER BY signer_key LIMIT 1;

-- name: MsigInsertDraft :exec
INSERT INTO msig.drafts (id, name, network, status, creator_signer_key, created_at, updated_at, expires_at)
VALUES ($1, $2, $3, 'collecting', $4, $5, $5, $6);

-- name: MsigGetDraft :one
SELECT * FROM msig.drafts WHERE id = $1;

-- name: MsigGetDraftForUpdate :one
SELECT * FROM msig.drafts WHERE id = $1 FOR UPDATE;

-- name: MsigUpdateDraft :exec
UPDATE msig.drafts SET
  name = $2, status = $3, threshold = $4, salt_hex = $5, config_hash = $6,
  predicted_address = $7, address = $8, deploy_error = $9, updated_at = $10
WHERE id = $1;

-- name: MsigListDraftsForSignerKeys :many
SELECT DISTINCT d.* FROM msig.drafts d
JOIN msig.draft_owners o ON o.draft_id = d.id
WHERE o.signer_key = ANY(string_to_array(sqlc.arg(signer_keys)::text, ','))
ORDER BY d.created_at DESC;

-- name: MsigListDeployingDrafts :many
SELECT * FROM msig.drafts WHERE status = 'deploying' ORDER BY updated_at;

-- name: MsigInsertDraftOwner :exec
INSERT INTO msig.draft_owners (draft_id, signer_key, label, joined_at) VALUES ($1, $2, $3, $4);

-- name: MsigDeleteDraftOwner :execrows
DELETE FROM msig.draft_owners WHERE draft_id = $1 AND signer_key = $2;

-- name: MsigListDraftOwners :many
SELECT * FROM msig.draft_owners WHERE draft_id = $1 ORDER BY signer_key;

-- name: MsigInsertInvite :exec
INSERT INTO msig.invites (id, type, draft_id, wallet_address, token_hash, label, invited_by, status, expires_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, 'open', $8, $9);

-- name: MsigGetInviteByTokenHash :one
SELECT * FROM msig.invites WHERE token_hash = $1;

-- name: MsigUseInvite :one
UPDATE msig.invites SET status = 'used', used_by_signer_key = sqlc.arg(signer_key)::text, used_at = sqlc.arg(now)::bigint
WHERE id = sqlc.arg(id) AND status = 'open' AND expires_at > sqlc.arg(now)
RETURNING *;

-- name: MsigListDraftInvites :many
SELECT * FROM msig.invites WHERE draft_id = $1 ORDER BY created_at;

-- name: MsigListWalletInvites :many
SELECT * FROM msig.invites WHERE wallet_address = $1 AND type = 'owner' ORDER BY created_at;

-- name: MsigRevokeDraftInvite :execrows
UPDATE msig.invites SET status = 'revoked' WHERE id = $1 AND draft_id = $2 AND status = 'open';

-- name: MsigRevokeWalletInvite :execrows
UPDATE msig.invites SET status = 'revoked' WHERE id = $1 AND wallet_address = $2 AND status = 'open';

-- name: MsigRevokeOpenDraftInvites :exec
UPDATE msig.invites SET status = 'revoked' WHERE draft_id = $1 AND status = 'open';

-- name: MsigOwnerInviteUsedBy :one
SELECT * FROM msig.invites
WHERE type = 'owner' AND wallet_address = $1 AND used_by_signer_key = $2 AND status = 'used'
ORDER BY used_at DESC LIMIT 1;

-- name: MsigInsertProposal :exec
INSERT INTO msig.proposals (
  id, wallet_address, network, status, operation_json, created_by, threshold, tx_xdr,
  auth_entries_json, wallet_auth_entry_index, context_rule_ids_json, auth_digest_hex,
  valid_until_ledger, replaces_proposal_id, created_at, updated_at)
VALUES ($1, $2, $3, 'pending', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14);

-- name: MsigGetProposal :one
SELECT * FROM msig.proposals WHERE id = $1;

-- name: MsigGetProposalForUpdate :one
SELECT * FROM msig.proposals WHERE id = $1 FOR UPDATE;

-- name: MsigListProposals :many
SELECT * FROM msig.proposals
WHERE wallet_address = ANY(string_to_array(sqlc.arg(addresses)::text, ','))
  AND (sqlc.arg(status)::text = '' OR status = sqlc.arg(status)::text)
  AND (sqlc.arg(before)::bigint = 0 OR created_at < sqlc.arg(before)::bigint)
ORDER BY created_at DESC
LIMIT sqlc.arg(row_limit);

-- name: MsigSetProposalStatus :exec
UPDATE msig.proposals SET status = $2, tx_hash = $3, failure_reason = $4, updated_at = $5 WHERE id = $1;

-- name: MsigClaimProposalSubmit :one
UPDATE msig.proposals SET status = 'submitting', submit_started_at = sqlc.arg(now)::bigint, updated_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND status = 'ready'
RETURNING id;

-- name: MsigListSubmittingProposals :many
SELECT * FROM msig.proposals WHERE status = 'submitting' ORDER BY submit_started_at;

-- name: MsigUpsertApproval :exec
INSERT INTO msig.approvals (proposal_id, signer_key, kind, signature_hex, delegated_template_xdr, delegated_signed_entry, approved_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (proposal_id, signer_key) DO UPDATE
SET kind = EXCLUDED.kind, signature_hex = EXCLUDED.signature_hex,
    delegated_template_xdr = EXCLUDED.delegated_template_xdr,
    delegated_signed_entry = EXCLUDED.delegated_signed_entry, approved_at = EXCLUDED.approved_at;

-- name: MsigListApprovals :many
SELECT * FROM msig.approvals WHERE proposal_id = $1 ORDER BY signer_key;

-- name: MsigListApprovalsForProposals :many
SELECT * FROM msig.approvals WHERE proposal_id = ANY(string_to_array(sqlc.arg(ids)::text, ',')::uuid[]);

-- name: MsigDeleteApproval :exec
DELETE FROM msig.approvals WHERE proposal_id = $1 AND signer_key = $2;

-- name: MsigInsertRejection :exec
INSERT INTO msig.rejections (proposal_id, signer_key, rejected_at) VALUES ($1, $2, $3)
ON CONFLICT DO NOTHING;

-- name: MsigListRejections :many
SELECT * FROM msig.rejections WHERE proposal_id = $1 ORDER BY signer_key;

-- name: MsigListRejectionsForProposals :many
SELECT * FROM msig.rejections WHERE proposal_id = ANY(string_to_array(sqlc.arg(ids)::text, ',')::uuid[]);

-- name: MsigDeleteRejection :exec
DELETE FROM msig.rejections WHERE proposal_id = $1 AND signer_key = $2;

-- name: InsertNotification :one
-- Returns no rows when dedupe_key collides with an existing (user_id, type,
-- dedupe_key) row — the caller treats a zero-row result as "already
-- recorded, skip the push" rather than an error.
INSERT INTO notifications (user_id, type, title, body, metadata, dedupe_key)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (user_id, type, dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING
RETURNING id;

-- The type filter in the list and count queries hides kinds the inbox no
-- longer shows. Money moving belongs to the wallet's own history, and the
-- cosign kinds were only ever recorded for the person who acted.
-- funding_completed is still written, as its dedupe_key keeps its push to one
-- per deposit; the other five are no longer written. Keep the four copies of
-- the list the same.

-- name: ListNotificationsForUser :many
-- cursor is the created_at of the last row the caller already has; pass NULL
-- for the first page. Keyset pagination, not OFFSET, so paging stays cheap as
-- a user's history grows.
SELECT id, type, title, body, metadata, read_at, created_at
FROM notifications
WHERE user_id = sqlc.arg('user_id')
  AND (sqlc.narg('cursor')::timestamptz IS NULL OR created_at < sqlc.narg('cursor'))
  AND type NOT IN ('transaction_relayed', 'funding_completed', 'cosign_created', 'cosign_signed', 'cosign_submitted', 'cosign_cancelled')
ORDER BY created_at DESC
LIMIT sqlc.arg('row_limit');

-- name: CountUnreadNotifications :one
SELECT COUNT(*)
FROM notifications
WHERE user_id = $1 AND read_at IS NULL
  AND type NOT IN ('transaction_relayed', 'funding_completed', 'cosign_created', 'cosign_signed', 'cosign_submitted', 'cosign_cancelled');

-- name: MarkNotificationRead :execrows
UPDATE notifications
SET read_at = NOW()
WHERE id = $1 AND user_id = $2 AND read_at IS NULL;

-- name: MarkAllNotificationsRead :exec
UPDATE notifications
SET read_at = NOW()
WHERE user_id = $1 AND read_at IS NULL;

-- Wallet-scope counterparts (sub is a wallet address, not a users.id UUID —
-- see WalletAuthService.IssueWalletTokenPair). Same shape as the user_id
-- queries above, targeting the wallet_address column and its own partial
-- indexes (migration 000033) instead.

-- name: InsertNotificationForWallet :one
INSERT INTO notifications (wallet_address, type, title, body, metadata, dedupe_key)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (wallet_address, type, dedupe_key) WHERE dedupe_key IS NOT NULL AND wallet_address IS NOT NULL DO NOTHING
RETURNING id;

-- name: ListNotificationsForWallet :many
SELECT id, type, title, body, metadata, read_at, created_at
FROM notifications
WHERE wallet_address = sqlc.arg('wallet_address')
  AND (sqlc.narg('cursor')::timestamptz IS NULL OR created_at < sqlc.narg('cursor'))
  AND type NOT IN ('transaction_relayed', 'funding_completed', 'cosign_created', 'cosign_signed', 'cosign_submitted', 'cosign_cancelled')
ORDER BY created_at DESC
LIMIT sqlc.arg('row_limit');

-- name: CountUnreadNotificationsForWallet :one
SELECT COUNT(*)
FROM notifications
WHERE wallet_address = $1 AND read_at IS NULL
  AND type NOT IN ('transaction_relayed', 'funding_completed', 'cosign_created', 'cosign_signed', 'cosign_submitted', 'cosign_cancelled');

-- name: MarkNotificationReadForWallet :execrows
UPDATE notifications
SET read_at = NOW()
WHERE id = $1 AND wallet_address = $2 AND read_at IS NULL;

-- name: MarkAllNotificationsReadForWallet :exec
UPDATE notifications
SET read_at = NOW()
WHERE wallet_address = $1 AND read_at IS NULL;

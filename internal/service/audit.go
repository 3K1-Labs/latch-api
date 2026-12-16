package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net"

	"github.com/google/uuid"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/sqlc-dev/pqtype"
)

type AuditAction string

const (
	ActionRegister                AuditAction = "register"
	ActionEmailVerified           AuditAction = "email_verified"
	ActionTokenRotated            AuditAction = "token_rotated"
	ActionBackupStored            AuditAction = "backup_stored"
	ActionBackupUpdated           AuditAction = "backup_updated"
	ActionRecoveryInitiated       AuditAction = "recovery_initiated"
	ActionRecoveryCompleted       AuditAction = "recovery_completed"
	ActionLogout                  AuditAction = "logout"
	ActionCosignCreated           AuditAction = "cosign_created"
	ActionCosignSigned            AuditAction = "cosign_signed"
	ActionCosignSubmitted         AuditAction = "cosign_submitted"
	ActionCosignCancelled         AuditAction = "cosign_cancelled"
	ActionWalletSignIn            AuditAction = "wallet_sign_in"
	ActionWCKBundleStored         AuditAction = "wck_bundle_stored"
	ActionPushRegistered          AuditAction = "push_registered"
	ActionPushUnregistered        AuditAction = "push_unregistered"
	ActionMembershipAnnounced     AuditAction = "membership_announced"
	ActionSmartAccountRegistered  AuditAction = "smart_account_registered"
	ActionSmartAccountDeployed    AuditAction = "smart_account_deployed"
	ActionTransactionRelayed      AuditAction = "transaction_relayed"
	ActionFundingIntentCreated    AuditAction = "funding_intent_created"
	ActionPasskeyCredentialLookup AuditAction = "passkey_credential_lookup" //nolint:gosec // G101 false positive: audit action name, not a credential
	ActionBackupSignerAdded       AuditAction = "backup_signer_added"
	ActionBackupSignerRemoved     AuditAction = "backup_signer_removed"
	ActionDeviceRegistered        AuditAction = "device_registered"
	ActionDeviceUnregistered      AuditAction = "device_unregistered"
	ActionFundingCompleted        AuditAction = "funding_completed"
)

// Context-rule actions, one per confirmed on-chain change. A rule decides
// who can do what with the account, so every change is recorded.
const (
	ActionContextRuleAdded         AuditAction = "context_rule_added"
	ActionContextRuleRemoved       AuditAction = "context_rule_removed"
	ActionContextRuleExpiryUpdated AuditAction = "context_rule_expiry_updated"
	ActionContextRuleRenamed       AuditAction = "context_rule_renamed"
	ActionRuleSignerAdded          AuditAction = "rule_signer_added"
	ActionRuleSignerRemoved        AuditAction = "rule_signer_removed"
	ActionPolicyAdded              AuditAction = "policy_added"
	ActionPolicyRemoved            AuditAction = "policy_removed"
	ActionThresholdUpdated         AuditAction = "threshold_updated"
	ActionSpendingLimitUpdated     AuditAction = "spending_limit_updated"
	// ActionContextRuleChanged is a confirmed admin call with no more
	// specific action.
	ActionContextRuleChanged AuditAction = "context_rule_changed"
	// Session and allowance lifecycle: a confirmed add or remove of a rule
	// whose indexed purpose is session or allowance.
	ActionSessionCreated   AuditAction = "session_created"
	ActionSessionRevoked   AuditAction = "session_revoked"
	ActionAllowanceCreated AuditAction = "allowance_created"
	ActionAllowanceRevoked AuditAction = "allowance_revoked"
)

// RuleChangeAction is the audit action for a confirmed contract function.
// purpose is the affected rule's indexed purpose: adding or removing a
// session or allowance rule records that specifically.
func RuleChangeAction(function, purpose string) AuditAction {
	switch {
	case function == "add_context_rule" && purpose == "session":
		return ActionSessionCreated
	case function == "remove_context_rule" && purpose == "session":
		return ActionSessionRevoked
	case function == "add_context_rule" && purpose == "allowance":
		return ActionAllowanceCreated
	case function == "remove_context_rule" && purpose == "allowance":
		return ActionAllowanceRevoked
	}
	switch function {
	case "add_context_rule":
		return ActionContextRuleAdded
	case "remove_context_rule":
		return ActionContextRuleRemoved
	case "update_context_rule_valid_until":
		return ActionContextRuleExpiryUpdated
	case "update_context_rule_name":
		return ActionContextRuleRenamed
	case "add_signer", "batch_add_signer":
		return ActionRuleSignerAdded
	case "remove_signer":
		return ActionRuleSignerRemoved
	case "add_policy":
		return ActionPolicyAdded
	case "remove_policy":
		return ActionPolicyRemoved
	case "set_threshold":
		return ActionThresholdUpdated
	case "set_spending_limit":
		return ActionSpendingLimitUpdated
	default:
		return ActionContextRuleChanged
	}
}

type AuditService struct {
	q *db.Queries
}

func NewAuditService(q *db.Queries) *AuditService {
	return &AuditService{q: q}
}

// Log writes an immutable audit entry. Errors are non-fatal — audit failure
// should never block the user action.
func (s *AuditService) Log(ctx context.Context, userID, action, ipAddr, userAgent string, metadata map[string]any) {
	var nullUID uuid.NullUUID
	if uid, err := uuid.Parse(userID); err == nil {
		nullUID = uuid.NullUUID{UUID: uid, Valid: true}
	}

	var inet pqtype.Inet
	if ipAddr != "" {
		if ip := net.ParseIP(ipAddr); ip != nil {
			bits := len(ip) * 8
			inet = pqtype.Inet{IPNet: net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, Valid: true}
		}
	}

	var metaMsg pqtype.NullRawMessage
	if metadata != nil {
		if b, err := json.Marshal(metadata); err == nil {
			metaMsg = pqtype.NullRawMessage{RawMessage: b, Valid: true}
		}
	}

	err := s.q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		UserID:    nullUID,
		Action:    action,
		IpAddress: inet,
		UserAgent: sql.NullString{String: userAgent, Valid: userAgent != ""},
		Metadata:  metaMsg,
	})
	if err != nil {
		slog.Error("audit log failed", "action", action, "err", err)
	}
}

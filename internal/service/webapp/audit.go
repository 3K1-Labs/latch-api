package webapp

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

// AuditAction identifies a state-changing webapp action. Kept separate from
// service.AuditAction (mobile) because webapp session-user IDs live in
// webapp.users, not public.users — writing them through the mobile audit
// service would fail that table's foreign key on every call.
type AuditAction string

// On-ramp actions. These move customer money, so every state change is
// recorded: which destination a session was created for, and every subsequent
// status change. Without them a disputed deposit has no trail on our side.
const (
	ActionOnRampSessionCreated AuditAction = "onramp_session_created"
	ActionOnRampIntentUpdated  AuditAction = "onramp_intent_updated"
)

// Backup-signer actions. Adding or removing a signer changes who can spend
// from a smart account, so every state change is recorded.
const (
	ActionSignerAttached AuditAction = "signer_attached"
	ActionSignerAdded    AuditAction = "signer_added"
	ActionSignerRemoved  AuditAction = "signer_removed"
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

	err := s.q.InsertWebappAuditLog(ctx, db.InsertWebappAuditLogParams{
		UserID:    nullUID,
		Action:    action,
		IpAddress: inet,
		UserAgent: sql.NullString{String: userAgent, Valid: userAgent != ""},
		Metadata:  metaMsg,
	})
	if err != nil {
		slog.Error("webapp audit log failed", "action", action, "err", err)
	}
}

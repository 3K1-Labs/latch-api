package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRuleChangeAction(t *testing.T) {
	tests := map[string]AuditAction{
		"add_context_rule":                ActionContextRuleAdded,
		"remove_context_rule":             ActionContextRuleRemoved,
		"update_context_rule_valid_until": ActionContextRuleExpiryUpdated,
		"update_context_rule_name":        ActionContextRuleRenamed,
		"add_signer":                      ActionRuleSignerAdded,
		"batch_add_signer":                ActionRuleSignerAdded,
		"remove_signer":                   ActionRuleSignerRemoved,
		"add_policy":                      ActionPolicyAdded,
		"remove_policy":                   ActionPolicyRemoved,
		"set_threshold":                   ActionThresholdUpdated,
		"set_spending_limit":              ActionSpendingLimitUpdated,
		"upgrade":                         ActionContextRuleChanged, // F12: no longer a spending-limit change
	}
	for fn, want := range tests {
		assert.Equal(t, want, RuleChangeAction(fn, ""), fn)
		assert.Equal(t, want, RuleChangeAction(fn, "admin"), fn)
	}

	// F12: a session or allowance rule's add and remove are recorded as such.
	purposeTests := []struct {
		fn, purpose string
		want        AuditAction
	}{
		{"add_context_rule", "session", ActionSessionCreated},
		{"remove_context_rule", "session", ActionSessionRevoked},
		{"add_context_rule", "allowance", ActionAllowanceCreated},
		{"remove_context_rule", "allowance", ActionAllowanceRevoked},
		{"update_context_rule_valid_until", "session", ActionContextRuleExpiryUpdated},
		{"set_spending_limit", "allowance", ActionSpendingLimitUpdated},
	}
	for _, tc := range purposeTests {
		assert.Equal(t, tc.want, RuleChangeAction(tc.fn, tc.purpose), tc.fn+"/"+tc.purpose)
	}
}

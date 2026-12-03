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
	}
	for fn, want := range tests {
		assert.Equal(t, want, RuleChangeAction(fn), fn)
	}
}

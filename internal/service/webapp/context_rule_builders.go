package webapp

import (
	"fmt"
	"math/big"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// Contract limits from stellar-accounts 0.7.2 (smart_account/mod.rs). The
// builders below refuse anything the contract would reject, so a bad request
// fails with a 400 here instead of an on-chain error after signing.
const (
	maxRuleSigners      = 15  // MAX_SIGNERS (3010)
	maxRulePolicies     = 5   // MAX_POLICIES (3011)
	maxRuleNameBytes    = 20  // MAX_NAME_SIZE (3015), in bytes
	maxExternalKeyBytes = 256 // MAX_EXTERNAL_KEY_SIZE (3013)
)

// NewContextRule is the input to buildAddContextRule.
type NewContextRule struct {
	// ContextType is buildDefaultContextType() or
	// buildCallContractContextType(contract).
	ContextType xdr.ScVal
	Name        string
	// ValidUntil is the last ledger the rule is valid for; nil never expires.
	// Checking it against the current ledger is the caller's job.
	ValidUntil *uint32
	// Signers are signer ScVals from buildExternalSignerScVal or
	// buildDelegatedSignerScVal.
	Signers []xdr.ScVal
	// Policies maps a policy contract address (from the PolicyRegistry) to
	// its install params (from an encode*Params function).
	Policies map[string]xdr.ScVal
}

func accountContractID(account string) (xdr.ContractId, error) {
	id, err := contractIDFromAddress(account)
	if err != nil {
		return xdr.ContractId{}, fmt.Errorf("resolve smart account contract: %w", err)
	}
	return id, nil
}

func optionalU32(v *uint32) xdr.ScVal {
	if v == nil {
		return scVoid()
	}
	return scU32(*v)
}

func validateRuleName(name string) error {
	if len(name) > maxRuleNameBytes {
		return invalidRuleParams("rule name is %d bytes, the limit is %d", len(name), maxRuleNameBytes)
	}
	return nil
}

// validateSigners checks count, duplicates and external key size.
func validateSigners(signers []xdr.ScVal) error {
	if len(signers) > maxRuleSigners {
		return invalidRuleParams("a rule can have at most %d signers, got %d", maxRuleSigners, len(signers))
	}
	seen := map[string]bool{}
	for i, sg := range signers {
		raw, err := sg.MarshalBinary()
		if err != nil {
			return fmt.Errorf("encode signer %d: %w", i, err)
		}
		if seen[string(raw)] {
			return invalidRuleParams("signer %d is listed twice", i)
		}
		seen[string(raw)] = true
		if err := validateSignerShape(sg); err != nil {
			return err
		}
	}
	return nil
}

// validateSignerShape accepts only the two Signer variants and enforces the
// external key size limit.
func validateSignerShape(sg xdr.ScVal) error {
	if sg.Type != xdr.ScValTypeScvVec || sg.Vec == nil || *sg.Vec == nil || len(**sg.Vec) == 0 {
		return invalidRuleParams("signer is not a Signer enum value")
	}
	tuple := **sg.Vec
	if tuple[0].Type != xdr.ScValTypeScvSymbol || tuple[0].Sym == nil {
		return invalidRuleParams("signer is not a Signer enum value")
	}
	switch string(*tuple[0].Sym) {
	case "Delegated":
		if len(tuple) != 2 || tuple[1].Type != xdr.ScValTypeScvAddress {
			return invalidRuleParams("delegated signer must carry one address")
		}
	case "External":
		if len(tuple) != 3 || tuple[1].Type != xdr.ScValTypeScvAddress || tuple[2].Type != xdr.ScValTypeScvBytes || tuple[2].Bytes == nil {
			return invalidRuleParams("external signer must carry a verifier address and key bytes")
		}
		if n := len(*tuple[2].Bytes); n == 0 || n > maxExternalKeyBytes {
			return invalidRuleParams("external signer key is %d bytes, it must be 1 to %d", n, maxExternalKeyBytes)
		}
	default:
		return invalidRuleParams("unknown signer kind %q", string(*tuple[0].Sym))
	}
	return nil
}

// buildAddContextRule builds add_context_rule(context_type, name,
// valid_until, signers, policies) on the account.
func buildAddContextRule(account string, rule NewContextRule) (xdr.HostFunction, error) {
	if err := validateRuleName(rule.Name); err != nil {
		return xdr.HostFunction{}, err
	}
	if err := validateSigners(rule.Signers); err != nil {
		return xdr.HostFunction{}, err
	}
	if len(rule.Policies) > maxRulePolicies {
		return xdr.HostFunction{}, invalidRuleParams("a rule can have at most %d policies, got %d", maxRulePolicies, len(rule.Policies))
	}
	if len(rule.Signers) == 0 && len(rule.Policies) == 0 {
		return xdr.HostFunction{}, invalidRuleParams("a rule needs at least one signer or policy")
	}
	policies, err := sortedPolicyMap(rule.Policies)
	if err != nil {
		return xdr.HostFunction{}, err
	}
	id, err := accountContractID(account)
	if err != nil {
		return xdr.HostFunction{}, err
	}
	return invokeContractHostFunction(id, "add_context_rule",
		rule.ContextType, scString(rule.Name), optionalU32(rule.ValidUntil), scVec(rule.Signers...), policies), nil
}

// buildRemoveContextRule builds remove_context_rule(context_rule_id).
func buildRemoveContextRule(account string, ruleID uint32) (xdr.HostFunction, error) {
	id, err := accountContractID(account)
	if err != nil {
		return xdr.HostFunction{}, err
	}
	return invokeContractHostFunction(id, "remove_context_rule", scU32(ruleID)), nil
}

// buildUpdateValidUntil builds update_context_rule_valid_until(id,
// valid_until); nil removes the expiry.
func buildUpdateValidUntil(account string, ruleID uint32, validUntil *uint32) (xdr.HostFunction, error) {
	id, err := accountContractID(account)
	if err != nil {
		return xdr.HostFunction{}, err
	}
	return invokeContractHostFunction(id, "update_context_rule_valid_until", scU32(ruleID), optionalU32(validUntil)), nil
}

// buildUpdateRuleName builds update_context_rule_name(id, name).
func buildUpdateRuleName(account string, ruleID uint32, name string) (xdr.HostFunction, error) {
	if err := validateRuleName(name); err != nil {
		return xdr.HostFunction{}, err
	}
	id, err := accountContractID(account)
	if err != nil {
		return xdr.HostFunction{}, err
	}
	return invokeContractHostFunction(id, "update_context_rule_name", scU32(ruleID), scString(name)), nil
}

// buildAddPolicy builds add_policy(context_rule_id, policy, install_param).
func buildAddPolicy(account string, ruleID uint32, policy string, installParam xdr.ScVal) (xdr.HostFunction, error) {
	policyVal, err := scAddress(policy)
	if err != nil || policyVal.Address.Type != xdr.ScAddressTypeScAddressTypeContract {
		return xdr.HostFunction{}, invalidRuleParams("policy %q is not a contract address", policy)
	}
	id, err := accountContractID(account)
	if err != nil {
		return xdr.HostFunction{}, err
	}
	return invokeContractHostFunction(id, "add_policy", scU32(ruleID), policyVal, installParam), nil
}

// buildRemovePolicy builds remove_policy(context_rule_id, policy_id). The id
// is the policy's global id from ContextRuleSummary.PolicyIDs, not its address.
func buildRemovePolicy(account string, ruleID, policyID uint32) (xdr.HostFunction, error) {
	id, err := accountContractID(account)
	if err != nil {
		return xdr.HostFunction{}, err
	}
	return invokeContractHostFunction(id, "remove_policy", scU32(ruleID), scU32(policyID)), nil
}

// buildAddSigner builds add_signer(context_rule_id, signer).
func buildAddSigner(account string, ruleID uint32, signer xdr.ScVal) (xdr.HostFunction, error) {
	if err := validateSignerShape(signer); err != nil {
		return xdr.HostFunction{}, err
	}
	id, err := accountContractID(account)
	if err != nil {
		return xdr.HostFunction{}, err
	}
	return invokeContractHostFunction(id, "add_signer", scU32(ruleID), signer), nil
}

// buildBatchAddSigner builds batch_add_signer(context_rule_id, signers), a
// Latch smart account method (not part of stellar-accounts).
func buildBatchAddSigner(account string, ruleID uint32, signers []xdr.ScVal) (xdr.HostFunction, error) {
	if len(signers) == 0 {
		return xdr.HostFunction{}, invalidRuleParams("batch_add_signer needs at least one signer")
	}
	if err := validateSigners(signers); err != nil {
		return xdr.HostFunction{}, err
	}
	id, err := accountContractID(account)
	if err != nil {
		return xdr.HostFunction{}, err
	}
	return invokeContractHostFunction(id, "batch_add_signer", scU32(ruleID), scVec(signers...)), nil
}

// buildRemoveSigner builds remove_signer(context_rule_id, signer_id). The id
// is the signer's global id from ContextRuleSummary.SignerIDs.
func buildRemoveSigner(account string, ruleID, signerID uint32) (xdr.HostFunction, error) {
	id, err := accountContractID(account)
	if err != nil {
		return xdr.HostFunction{}, err
	}
	return invokeContractHostFunction(id, "remove_signer", scU32(ruleID), scU32(signerID)), nil
}

// buildSetThreshold builds set_threshold(threshold, context_rule,
// smart_account) on a threshold policy. The policy takes the whole
// ContextRule and checks threshold ≤ its signer count, so rule must be the
// account's current rule as read from chain.
func buildSetThreshold(policy string, threshold uint32, rule ContextRuleSummary, account string) (xdr.HostFunction, error) {
	if threshold == 0 || int(threshold) > len(rule.Signers) {
		return xdr.HostFunction{}, invalidRuleParams("threshold %d must be between 1 and the rule's %d signers", threshold, len(rule.Signers))
	}
	return buildPolicySetter(policy, "set_threshold", scU32(threshold), rule, account)
}

// buildSetSpendingLimit builds set_spending_limit(spending_limit,
// context_rule, smart_account) on a spending-limit policy. limit is in the
// token's smallest unit.
func buildSetSpendingLimit(policy string, limit *big.Int, rule ContextRuleSummary, account string) (xdr.HostFunction, error) {
	limitVal, err := positiveI128(limit)
	if err != nil {
		return xdr.HostFunction{}, err
	}
	return buildPolicySetter(policy, "set_spending_limit", limitVal, rule, account)
}

func buildPolicySetter(policy, fn string, value xdr.ScVal, rule ContextRuleSummary, account string) (xdr.HostFunction, error) {
	if rule.Raw.Type != xdr.ScValTypeScvMap {
		return xdr.HostFunction{}, fmt.Errorf("%s: context rule %d was not read from chain", fn, rule.ID)
	}
	policyID, err := contractIDFromAddress(policy)
	if err != nil {
		return xdr.HostFunction{}, invalidRuleParams("policy %q is not a contract address", policy)
	}
	accountVal, err := scAddress(account)
	if err != nil {
		return xdr.HostFunction{}, fmt.Errorf("encode smart account: %w", err)
	}
	return invokeContractHostFunction(policyID, fn, value, rule.Raw, accountVal), nil
}

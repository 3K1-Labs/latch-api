package webapp

import (
	"context"
	"errors"
	"testing"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSponsoredCall_PolicySetters(t *testing.T) {
	f := newRuleAdminFixture(t)
	wallet, err := scAddress(f.account)
	require.NoError(t, err)
	gWallet, err := scAddress(testGAddress)
	require.NoError(t, err)
	spendID, err := contractIDFromAddress(f.spendPolicy)
	require.NoError(t, err)
	thrID, err := contractIDFromAddress(f.thrPolic)
	require.NoError(t, err)
	sessionID, err := contractIDFromAddress(f.sessionPolicy)
	require.NoError(t, err)
	otherID, err := contractIDFromAddress(testContractAddress(t))
	require.NoError(t, err)
	walletID, err := contractIDFromAddress(f.account)
	require.NoError(t, err)
	rule := scMap(scMapEntry("id", scU32(2)))

	tests := []struct {
		name string
		fn   xdr.HostFunction
		want bool
	}{
		{"wallet call", invokeContractHostFunction(walletID, "remove_signer", scU32(0)), true},
		{"set_spending_limit", invokeContractHostFunction(spendID, "set_spending_limit", scI128(0, 1), rule, wallet), true},
		{"set_threshold", invokeContractHostFunction(thrID, "set_threshold", scU32(2), rule, wallet), true},
		{"setter on the wrong policy", invokeContractHostFunction(spendID, "set_threshold", scU32(2), rule, wallet), false},
		{"session policy has no sponsored setter", invokeContractHostFunction(sessionID, "set_allowed_fns", scVec(), rule, wallet), false},
		{"unregistered contract", invokeContractHostFunction(otherID, "set_threshold", scU32(2), rule, wallet), false},
		{"wrong arity", invokeContractHostFunction(thrID, "set_threshold", scU32(2)), false},
		{"wallet arg not an address", invokeContractHostFunction(thrID, "set_threshold", scU32(2), rule, scU32(1)), false},
		{"wallet arg is a G-address", invokeContractHostFunction(thrID, "set_threshold", scU32(2), rule, gWallet), false},
		{"not an invocation", xdr.HostFunction{Type: xdr.HostFunctionTypeHostFunctionTypeCreateContractV2}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := f.svc.tx.sponsoredCall(tc.fn)
			assert.Equal(t, tc.want, ok)
			if tc.want {
				assert.Equal(t, f.account, got)
			}
		})
	}
}

func TestRefuseKeyAuthorized(t *testing.T) {
	ctx := context.Background()
	signed := func(t *testing.T, account string, ids ...uint32) xdr.SorobanAuthorizationEntry {
		t.Helper()
		e := sampleAuthEntry(t, account, 1, 0, "transfer")
		payload, err := buildDelegatedAuthPayload(testGAddress, ids)
		require.NoError(t, err)
		e.Credentials.Address.Signature = payload
		return e
	}
	setup := func(t *testing.T) *ruleAdminFixture {
		f := newRuleAdminFixture(t)
		f.chain.rules[2] = f.keyRule(t, "allowance", f.asset, sessionKeyHex, f.spendPolicy, nil)
		f.chain.rules[3] = f.keyRule(t, "session", testContractAddress(t), sessionKeyHex, f.sessionPolicy, nil)
		f.chain.rules[4] = f.keyRule(t, "multisig", testContractAddress(t), sessionKeyHex, f.thrPolic, nil)
		return f
	}

	tests := []struct {
		name    string
		entries func(f *ruleAdminFixture) []xdr.SorobanAuthorizationEntry
		wantErr error
	}{
		{"owner's admin rule", func(f *ruleAdminFixture) []xdr.SorobanAuthorizationEntry {
			return []xdr.SorobanAuthorizationEntry{signed(t, f.account, 0, 0)}
		}, nil},
		{"threshold rule", func(f *ruleAdminFixture) []xdr.SorobanAuthorizationEntry {
			return []xdr.SorobanAuthorizationEntry{signed(t, f.account, 4)}
		}, nil},
		{"allowance key", func(f *ruleAdminFixture) []xdr.SorobanAuthorizationEntry {
			return []xdr.SorobanAuthorizationEntry{signed(t, f.account, 0, 2)}
		}, ErrKeyMustPayOwnFees},
		{"session key", func(f *ruleAdminFixture) []xdr.SorobanAuthorizationEntry {
			return []xdr.SorobanAuthorizationEntry{signed(t, f.account, 3)}
		}, ErrKeyMustPayOwnFees},
		{"unknown rule id", func(f *ruleAdminFixture) []xdr.SorobanAuthorizationEntry {
			return []xdr.SorobanAuthorizationEntry{signed(t, f.account, 40)}
		}, nil},
		{"unsigned entry", func(f *ruleAdminFixture) []xdr.SorobanAuthorizationEntry {
			return []xdr.SorobanAuthorizationEntry{sampleAuthEntry(t, f.account, 1, 0, "transfer")}
		}, nil},
		{"source-account credentials", func(f *ruleAdminFixture) []xdr.SorobanAuthorizationEntry {
			return []xdr.SorobanAuthorizationEntry{{Credentials: xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount}}}
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			err := f.svc.tx.refuseKeyAuthorized(ctx, tc.entries(f))
			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
		})
	}

	t.Run("skipped when neither key policy is configured", func(t *testing.T) {
		f := setup(t)
		registry, err := NewPolicyRegistry(map[PolicyKind]string{PolicyThreshold: f.thrPolic})
		require.NoError(t, err)
		f.svc.tx.registry = registry
		f.chain.readErr = errors.New("must not read")
		require.NoError(t, f.svc.tx.refuseKeyAuthorized(ctx, []xdr.SorobanAuthorizationEntry{signed(t, f.account, 2)}))
	})

	t.Run("rule read fails", func(t *testing.T) {
		f := setup(t)
		f.svc.tx.contextRules = NewContextRulesService(&errAfterNFakeRPC{t: t, errAfter: 0}, "https://rpc.example.com")
		err := f.svc.tx.refuseKeyAuthorized(ctx, []xdr.SorobanAuthorizationEntry{signed(t, f.account, 2)})
		require.ErrorContains(t, err, "read context rule 2")
	})

	t.Run("G-address entry is not a smart account", func(t *testing.T) {
		f := setup(t)
		g := keypair.MustRandom().Address()
		require.NoError(t, f.svc.tx.refuseKeyAuthorized(ctx, []xdr.SorobanAuthorizationEntry{signed(t, g, 2)}))
	})
}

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

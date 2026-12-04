package webapp

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// policyAccount is an account with an owner Default rule 0 listing a
// passkey, an ed25519 key and a delegated G, plus a USDC allowance rule 3
// held by a spender key: the shape that used to send the owner's own USDC
// transfers to the allowance rule.
type policyAccount struct {
	*ruleAdminFixture
	ownerG, ownerEd string
}

func newPolicyAccount(t *testing.T) policyAccount {
	t.Helper()
	f := newRuleAdminFixture(t)
	a := policyAccount{ruleAdminFixture: f, ownerG: keypair.MustRandom().Address(), ownerEd: strings.Repeat("22", 32)}
	adminKey, err := hex.DecodeString(adminKeyHex)
	require.NoError(t, err)
	edKey, err := hex.DecodeString(a.ownerEd)
	require.NoError(t, err)
	f.chain.rules[0] = buildTestRuleScVal("default", true, "",
		externalSignerScVal(t, f.webauthnVerifier, adminKey),
		externalSignerScVal(t, f.ed25519Verifier, edKey),
		delegatedSignerScVal(t, a.ownerG))
	f.chain.rules[3] = f.keyRule(t, "allowance", f.asset, sessionKeyHex, f.spendPolicy, nil)
	return a
}

func (a policyAccount) ruleWithPolicy(t *testing.T, name, target, keyHex, policy string) xdr.ScVal {
	t.Helper()
	return a.keyRule(t, name, target, keyHex, policy, nil)
}

func TestSelectRule_OwnerNeverGetsKeyRules(t *testing.T) {
	ctx := context.Background()
	a := newPolicyAccount(t)
	x := testContractAddress(t)
	tx := a.svc.tx

	tests := []struct {
		name    string
		signer  SignerRef
		target  string
		fn      string
		want    uint32
		wantErr error
	}{
		{"delegated owner sends USDC", tx.ownerSignerRef("delegated", a.ownerG, "", ""), a.asset, "transfer", 0, nil},
		{"ed25519 owner with known key", tx.ownerSignerRef("ed25519", "", "", a.ownerEd), a.asset, "transfer", 0, nil},
		{"ed25519 owner, key unknown (verifier fallback)", tx.ownerSignerRef("ed25519", "", "", ""), a.asset, "transfer", 0, nil},
		{"passkey owner", tx.ownerSignerRef("passkey", "", adminKeyHex, ""), a.asset, "transfer", 0, nil},
		{"passkey owner, key unknown", tx.ownerSignerRef("passkey", "", "", ""), a.asset, "transfer", 0, nil},
		{"owner approve on the fee token", tx.ownerSignerRef("ed25519", "", "", ""), a.asset, "approve", 0, nil},
		{"spender transfers within its allowance", externalSignerRef(a.ed25519Verifier, sessionKeyHex), a.asset, "transfer", 3, nil},
		{"spender approve is never allowed", externalSignerRef(a.ed25519Verifier, sessionKeyHex), a.asset, "approve", 0, ErrNoUsableRule},
		{"spender on another contract", externalSignerRef(a.ed25519Verifier, sessionKeyHex), x, "transfer", 0, ErrNoUsableRule},
		{"unknown delegated signer", delegatedSignerRef(keypair.MustRandom().Address()), a.asset, "transfer", 0, ErrNoUsableRule},
		{"no single signer still skips the allowance", tx.ownerSignerRef("delegated", "", "", ""), a.asset, "transfer", 0, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, _, err := tx.contextRules.SelectRule(ctx, a.account, tc.signer, tc.target, tc.fn)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, id)
		})
	}
}

func TestSelectRule_OwnSendRuleWinsOverDefault(t *testing.T) {
	a := newPolicyAccount(t)
	edKey, err := hex.DecodeString(a.ownerEd)
	require.NoError(t, err)
	a.chain.rules[5] = buildTestRuleScVal("send-usdc", false, a.asset, externalSignerScVal(t, a.ed25519Verifier, edKey))

	id, discovery, err := a.svc.tx.contextRules.SelectRule(context.Background(), a.account, externalSignerRef(a.ed25519Verifier, a.ownerEd), a.asset, "transfer")
	require.NoError(t, err)
	assert.Equal(t, uint32(5), id)
	assert.Equal(t, ContextRuleDiscoveryMatched, discovery)
}

func TestSelectRule_SessionRule(t *testing.T) {
	ctx := context.Background()
	a := newPolicyAccount(t)
	x := testContractAddress(t)
	a.chain.rules[4] = a.ruleWithPolicy(t, "session", x, sessionKeyHex, a.sessionPolicy)
	a.chain.policyReads["get_allowed_fns:4"] = scVec(scSymbol("play"))
	sessionKey := externalSignerRef(a.ed25519Verifier, sessionKeyHex)
	rules := a.svc.tx.contextRules

	id, _, err := rules.SelectRule(ctx, a.account, externalSignerRef(a.ed25519Verifier, a.ownerEd), x, "play")
	require.NoError(t, err)
	assert.Equal(t, uint32(0), id, "the owner never signs under the session rule")

	id, _, err = rules.SelectRule(ctx, a.account, verifierSignerRef(a.ed25519Verifier), x, "play")
	require.NoError(t, err)
	assert.Equal(t, uint32(0), id, "nor does an owner matched by verifier only")

	id, _, err = rules.SelectRule(ctx, a.account, sessionKey, x, "play")
	require.NoError(t, err)
	assert.Equal(t, uint32(4), id)

	_, _, err = rules.SelectRule(ctx, a.account, sessionKey, x, "claim")
	require.ErrorIs(t, err, ErrNoUsableRule)

	delete(a.chain.policyReads, "get_allowed_fns:4")
	_, _, err = rules.SelectRule(ctx, a.account, sessionKey, x, "play")
	require.ErrorContains(t, err, "read allowed functions of rule 4")
}

func TestSelectRule_UnknownAndThresholdPolicies(t *testing.T) {
	ctx := context.Background()
	unknownPolicy := testContractAddress(t)
	weightedPolicy := testContractAddress(t)

	tests := []struct {
		name      string
		policy    func(a policyAccount) string
		threshold *uint32
		signer    func(a policyAccount) SignerRef
		want      uint32
		wantErr   string
	}{
		{"unknown policy: never for the owner", func(policyAccount) string { return unknownPolicy }, nil,
			func(a policyAccount) SignerRef { return externalSignerRef(a.ed25519Verifier, sessionKeyHex) }, 0, "no context rule"},
		{"unknown policy: allowed with no single signer", func(policyAccount) string { return unknownPolicy }, nil,
			func(policyAccount) SignerRef { return SignerRef{} }, 6, ""},
		{"threshold 2: not for one signer", func(a policyAccount) string { return a.thrPolic }, u32p(2),
			func(a policyAccount) SignerRef { return externalSignerRef(a.ed25519Verifier, sessionKeyHex) }, 0, "no context rule"},
		{"threshold 2: a multisig proposal may use it", func(a policyAccount) string { return a.thrPolic }, u32p(2),
			func(policyAccount) SignerRef { return SignerRef{} }, 6, ""},
		{"threshold 1: one signer meets it", func(a policyAccount) string { return a.thrPolic }, u32p(1),
			func(a policyAccount) SignerRef { return externalSignerRef(a.ed25519Verifier, sessionKeyHex) }, 6, ""},
		{"threshold unreadable", func(a policyAccount) string { return a.thrPolic }, nil,
			func(a policyAccount) SignerRef { return externalSignerRef(a.ed25519Verifier, sessionKeyHex) }, 0, "read threshold of rule 6"},
		{"weighted threshold: never", func(policyAccount) string { return weightedPolicy }, nil,
			func(policyAccount) SignerRef { return SignerRef{} }, 0, "no context rule"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := newPolicyAccount(t)
			registry, err := NewPolicyRegistry(map[PolicyKind]string{
				PolicySession: a.sessionPolicy, PolicySpendingLimit: a.spendPolicy,
				PolicyThreshold: a.thrPolic, PolicyWeightedThreshold: weightedPolicy,
			})
			require.NoError(t, err)
			rules := NewContextRulesService(a.chain, "https://rpc.example.com", registry)
			// Only rule 6 exists, so nothing falls back to a Default rule.
			a.chain.rules = map[uint32]xdr.ScVal{6: a.ruleWithPolicy(t, "rule", a.asset, sessionKeyHex, tc.policy(a))}
			if tc.threshold != nil {
				a.chain.policyReads["get_threshold:6"] = scU32(*tc.threshold)
			}

			id, _, err := rules.SelectRule(ctx, a.account, tc.signer(a), a.asset, "transfer")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, id)
		})
	}
}

// F2: with rule 0 removed, selection picks the rule that exists or fails
// with ErrNoUsableRule. It never names rule 0.
func TestSelectRule_NeverFallsBackToRuleZero(t *testing.T) {
	ctx := context.Background()
	a := newPolicyAccount(t)
	edKey, err := hex.DecodeString(a.ownerEd)
	require.NoError(t, err)
	rules := a.svc.tx.contextRules

	a.chain.rules = map[uint32]xdr.ScVal{2: buildTestRuleScVal("default", true, "", externalSignerScVal(t, a.ed25519Verifier, edKey))}
	for name, call := range map[string]func() (uint32, ContextRuleDiscovery, error){
		"owner send": func() (uint32, ContextRuleDiscovery, error) {
			return rules.SelectRule(ctx, a.account, verifierSignerRef(a.ed25519Verifier), a.asset, "transfer")
		},
		"default rule": func() (uint32, ContextRuleDiscovery, error) { return rules.DiscoverDefaultContextRule(ctx, a.account) },
		"contract discovery": func() (uint32, ContextRuleDiscovery, error) {
			return rules.DiscoverContextRule(ctx, a.account, a.asset)
		},
	} {
		id, _, err := call()
		require.NoError(t, err, name)
		assert.Equal(t, uint32(2), id, name)
	}

	a.chain.rules = map[uint32]xdr.ScVal{2: buildTestRuleScVal("send-xlm", false, testContractAddress(t), externalSignerScVal(t, a.ed25519Verifier, edKey))}
	_, _, err = rules.DiscoverDefaultContextRule(ctx, a.account)
	require.ErrorIs(t, err, ErrNoUsableRule)
	_, _, err = rules.SelectRule(ctx, a.account, verifierSignerRef(a.ed25519Verifier), a.asset, "transfer")
	require.ErrorIs(t, err, ErrNoUsableRule)
	_, _, err = rules.DiscoverContextRule(ctx, a.account, a.asset)
	require.ErrorIs(t, err, ErrNoUsableRule)
}

func TestSetupSendRules_AllowanceDoesNotCountAsConfigured(t *testing.T) {
	ctx := context.Background()
	a := newPolicyAccount(t)
	in := SetupSendRulesInput{SmartAccountAddress: a.account, SignerType: "ed25519", AssetID: "USDC", PublicKeyHex: a.ownerEd}

	// Only the spender's allowance rule covers USDC: the owner has no send
	// rule of its own yet, so one is built.
	res, err := a.svc.tx.SetupSendRules(ctx, in, a.catalog)
	require.NoError(t, err)
	assert.False(t, res.AlreadyConfigured)
	assert.Contains(t, a.chain.built, "add_context_rule")

	edKey, err := hex.DecodeString(a.ownerEd)
	require.NoError(t, err)
	a.chain.rules[5] = buildTestRuleScVal("send-usdc", false, a.asset, externalSignerScVal(t, a.ed25519Verifier, edKey))
	res, err = a.svc.tx.SetupSendRules(ctx, in, a.catalog)
	require.NoError(t, err)
	assert.True(t, res.AlreadyConfigured, "the owner's own send rule counts")
}

func TestOnlyBundlerSigners(t *testing.T) {
	bundler := keypair.MustRandom().Address()
	user := keypair.MustRandom().Address()
	tests := []struct {
		name    string
		signers []ContextRuleSigner
		want    bool
	}{
		{"bundler only", []ContextRuleSigner{{Kind: "Delegated", GAddress: bundler}}, true},
		{"user's delegated key", []ContextRuleSigner{{Kind: "Delegated", GAddress: user}}, false},
		{"bundler and user", []ContextRuleSigner{{Kind: "Delegated", GAddress: bundler}, {Kind: "Delegated", GAddress: user}}, false},
		{"passkey owner", []ContextRuleSigner{{Kind: "External", VerifierAddress: "C"}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, onlyBundlerSigners(ContextRuleSummary{Signers: tc.signers}, bundler))
		})
	}
}

// F9: a Default rule owned by anyone but the bundler never gets a second
// signer, which would make every admin call need both.
func TestSetupSwapRules_OnlyBundlerDefaultGetsASigner(t *testing.T) {
	ctx := context.Background()
	newKey := strings.Repeat("cc", 65)
	tests := []struct {
		name    string
		owner   func(a policyAccount) string
		wantErr error
	}{
		{"user's delegated key owns Default", func(policyAccount) string { return keypair.MustRandom().Address() }, ErrSignerRuleNotFound},
		{"bundler-only Default gains its first owner", func(a policyAccount) string { return a.svc.tx.bundler.PublicKey() }, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := newPolicyAccount(t)
			a.chain.rules = map[uint32]xdr.ScVal{0: buildTestRuleScVal("default", true, "", delegatedSignerScVal(t, tc.owner(a)))}
			_, err := a.svc.tx.SetupSwapRules(ctx, SetupSwapRulesInput{SmartAccountAddress: a.account, SignerType: "passkey", KeyDataHex: newKey})
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Empty(t, a.chain.built)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []string{"add_signer"}, a.chain.built)
		})
	}
}

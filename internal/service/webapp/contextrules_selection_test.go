package webapp

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gapRulesService serves canned simulateReadCall responses in call order,
// where a nil entry is a missing rule id (a gap left by remove_context_rule).
// latestLedger, when non-nil, backs GetLatestLedger and counts its calls.
func gapRulesService(t *testing.T, latestLedger func() (int64, error), responses ...*xdr.ScVal) (*ContextRulesService, *int) {
	t.Helper()
	ledgerCalls := 0
	rpc := &simulateReadFakeRPC{t: t, responses: responses}
	rpc.latestLedgerFn = func(context.Context, string) (int64, error) {
		ledgerCalls++
		require.NotNil(t, latestLedger, "unexpected GetLatestLedger call")
		return latestLedger()
	}
	return NewContextRulesService(rpc, "https://rpc.example.com", nil), &ledgerCalls
}

func ledgerAt(seq int64) func() (int64, error) {
	return func() (int64, error) { return seq, nil }
}

// withRuleFields adds extra ContextRule fields (valid_until, policies, ids)
// to a rule built by buildTestRuleScVal.
func withRuleFields(rule xdr.ScVal, entries ...xdr.ScMapEntry) xdr.ScVal {
	m := append(xdr.ScMap{}, **rule.Map...)
	m = append(m, entries...)
	return scMap(m...)
}

func expiresAt(rule xdr.ScVal, ledger uint32) xdr.ScVal {
	return withRuleFields(rule, scMapEntry("valid_until", scU32(ledger)))
}

func TestContextRules_GapSafeScan(t *testing.T) {
	// Live ids 0, 2 and 5 with count 3: the old 0..count scan stopped at id
	// 2 and never saw rule 5.
	target := testContractAddress(t)
	g := testGAddress
	rule0 := buildTestRuleScVal("send-xlm", false, testContractAddress(t))
	rule2 := buildTestRuleScVal("send-eurc", false, testContractAddress(t))
	rule5Default := buildTestRuleScVal("backup", true, "", delegatedSignerScVal(t, g))
	rule5Target := buildTestRuleScVal("send-usdc", false, target, delegatedSignerScVal(t, g))
	scan := func(rule5 xdr.ScVal) []*xdr.ScVal {
		return []*xdr.ScVal{scValPtr(scU32(3)), &rule0, nil, &rule2, nil, nil, &rule5}
	}
	account := testContractAddress(t)
	ctx := context.Background()

	t.Run("ListContextRules returns every live rule", func(t *testing.T) {
		svc, _ := gapRulesService(t, nil, scan(rule5Target)...)
		rules, err := svc.ListContextRules(ctx, account)
		require.NoError(t, err)
		ids := make([]uint32, len(rules))
		for i, r := range rules {
			ids[i] = r.ID
		}
		assert.Equal(t, []uint32{0, 2, 5}, ids)
	})

	t.Run("DiscoverContextRule matches the rule past the gaps", func(t *testing.T) {
		svc, _ := gapRulesService(t, nil, scan(rule5Target)...)
		id, discovery, err := svc.DiscoverContextRule(ctx, account, target)
		require.NoError(t, err)
		assert.Equal(t, uint32(5), id)
		assert.Equal(t, ContextRuleDiscoveryMatched, discovery)
	})

	t.Run("DiscoverDefaultContextRule finds a Default rule past the gaps", func(t *testing.T) {
		svc, _ := gapRulesService(t, nil, scan(rule5Default)...)
		id, discovery, err := svc.DiscoverDefaultContextRule(ctx, account)
		require.NoError(t, err)
		assert.Equal(t, uint32(5), id)
		assert.Equal(t, ContextRuleDiscoveryDefault, discovery)
	})

	t.Run("FindRuleForSigner finds the signer's rule past the gaps", func(t *testing.T) {
		svc, _ := gapRulesService(t, nil, scan(rule5Default)...)
		id, discovery, ok, err := svc.FindRuleForSigner(ctx, account, delegatedSignerRef(g), "")
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, uint32(5), id)
		assert.Equal(t, ContextRuleDiscoveryDefault, discovery)
	})
}

func TestContextRules_ScanCapReturnsWhatItFound(t *testing.T) {
	// count says 2 but only one rule exists within the scan cap: the scan
	// stops at maxContextRuleScan instead of probing forever.
	rule0 := buildTestRuleScVal("default", true, "")
	responses := []*xdr.ScVal{scValPtr(scU32(2)), &rule0}
	for i := 1; i < maxContextRuleScan; i++ {
		responses = append(responses, nil)
	}
	svc, _ := gapRulesService(t, nil, responses...)

	rules, err := svc.ListContextRules(context.Background(), testContractAddress(t))
	require.NoError(t, err)
	require.Len(t, rules, 1)
	assert.Equal(t, uint32(0), rules[0].ID)
}

func TestParseContextRuleSummary_FullRule(t *testing.T) {
	policyA, policyB := testContractAddress(t), testContractAddress(t)
	policyAVal, err := scAddress(policyA)
	require.NoError(t, err)
	policyBVal, err := scAddress(policyB)
	require.NoError(t, err)
	base := buildTestRuleScVal("session", false, testContractAddress(t), delegatedSignerScVal(t, testGAddress))

	tests := []struct {
		name           string
		rule           xdr.ScVal
		wantValidUntil *uint32
		wantPolicies   []string
		wantPolicyIDs  []uint32
		wantSignerIDs  []uint32
	}{
		{
			name: "no expiry and no policies",
			rule: withRuleFields(base,
				scMapEntry("valid_until", scVoid()),
				scMapEntry("policies", scVec()),
				scMapEntry("policy_ids", scVec()),
				scMapEntry("signer_ids", scVec(scU32(7))),
			),
			wantSignerIDs: []uint32{7},
		},
		{
			name: "expiry and two policies",
			rule: withRuleFields(base,
				scMapEntry("valid_until", scU32(123456)),
				scMapEntry("policies", scVec(policyAVal, policyBVal)),
				scMapEntry("policy_ids", scVec(scU32(3), scU32(9))),
				scMapEntry("signer_ids", scVec(scU32(7))),
			),
			wantValidUntil: func() *uint32 { v := uint32(123456); return &v }(),
			wantPolicies:   []string{policyA, policyB},
			wantPolicyIDs:  []uint32{3, 9},
			wantSignerIDs:  []uint32{7},
		},
		{
			name: "fields absent (older read shape)",
			rule: base,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseContextRuleSummary(4, tc.rule)
			assert.Equal(t, uint32(4), got.ID)
			assert.Equal(t, tc.wantValidUntil, got.ValidUntil)
			assert.Equal(t, tc.wantPolicies, got.Policies)
			assert.Equal(t, tc.wantPolicyIDs, got.PolicyIDs)
			assert.Equal(t, tc.wantSignerIDs, got.SignerIDs)
		})
	}
}

func TestContextRuleSummary_IsExpired(t *testing.T) {
	at := func(v uint32) *uint32 { return &v }
	tests := []struct {
		name       string
		validUntil *uint32
		ledger     uint32
		want       bool
	}{
		{"no expiry", nil, 1_000_000, false},
		{"last valid ledger", at(100), 100, false},
		{"one ledger past", at(100), 101, true},
		{"well before", at(100), 10, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ContextRuleSummary{ValidUntil: tc.validUntil}.IsExpired(tc.ledger))
		})
	}
}

func TestDiscoverContextRule_SkipsExpiringRules(t *testing.T) {
	const ledger = 1000
	target := testContractAddress(t)
	defaultRule := buildTestRuleScVal("default", true, "")

	tests := []struct {
		name          string
		validUntil    uint32
		wantID        uint32
		wantDiscovery ContextRuleDiscovery
	}{
		{"already expired", ledger - 1, 0, ContextRuleDiscoveryDefault},
		{"expires inside the auth-entry margin", ledger + expiryMarginLedgers - 1, 0, ContextRuleDiscoveryDefault},
		{"expires exactly at the margin", ledger + expiryMarginLedgers, 1, ContextRuleDiscoveryMatched},
		{"expires well after", ledger + 100_000, 1, ContextRuleDiscoveryMatched},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sendRule := expiresAt(buildTestRuleScVal("send-usdc", false, target), tc.validUntil)
			svc, _ := gapRulesService(t, ledgerAt(ledger), scValPtr(scU32(2)), &defaultRule, &sendRule)

			id, discovery, err := svc.DiscoverContextRule(context.Background(), testContractAddress(t), target)
			require.NoError(t, err)
			assert.Equal(t, tc.wantID, id)
			assert.Equal(t, tc.wantDiscovery, discovery)
		})
	}
}

func TestContextRules_LedgerFetchedOnlyWhenNeeded(t *testing.T) {
	target := testContractAddress(t)

	t.Run("no rule has an expiry: no ledger call", func(t *testing.T) {
		rule := buildTestRuleScVal("send-usdc", false, target)
		svc, calls := gapRulesService(t, nil, scValPtr(scU32(1)), &rule)
		_, _, err := svc.DiscoverContextRule(context.Background(), testContractAddress(t), target)
		require.NoError(t, err)
		assert.Equal(t, 0, *calls)
	})

	t.Run("several expiring rules: one ledger call", func(t *testing.T) {
		d1 := expiresAt(buildTestRuleScVal("a", true, ""), 1)
		d2 := expiresAt(buildTestRuleScVal("b", true, ""), 2)
		d3 := buildTestRuleScVal("c", true, "")
		svc, calls := gapRulesService(t, ledgerAt(5000), scValPtr(scU32(3)), &d1, &d2, &d3)
		id, discovery, err := svc.DiscoverDefaultContextRule(context.Background(), testContractAddress(t))
		require.NoError(t, err)
		assert.Equal(t, uint32(2), id)
		assert.Equal(t, ContextRuleDiscoveryDefault, discovery)
		assert.Equal(t, 1, *calls)
	})

	t.Run("ledger error is returned", func(t *testing.T) {
		d := expiresAt(buildTestRuleScVal("a", true, ""), 1)
		svc, _ := gapRulesService(t, func() (int64, error) { return 0, errors.New("rpc down") }, scValPtr(scU32(1)), &d)
		_, _, err := svc.DiscoverDefaultContextRule(context.Background(), testContractAddress(t))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "get latest ledger")
	})

	t.Run("out-of-range ledger is an error", func(t *testing.T) {
		d := expiresAt(buildTestRuleScVal("a", true, ""), 1)
		svc, _ := gapRulesService(t, ledgerAt(-1), scValPtr(scU32(1)), &d)
		_, _, err := svc.DiscoverDefaultContextRule(context.Background(), testContractAddress(t))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "out of range")
	})
}

func TestFindRuleForSigner_Selection(t *testing.T) {
	target := testContractAddress(t)
	verifier := testContractAddress(t)
	owner, err := keypair.Random()
	require.NoError(t, err)
	session, err := keypair.Random()
	require.NoError(t, err)

	ownerSend := buildTestRuleScVal("send-usdc", false, target, delegatedSignerScVal(t, owner.Address()))
	sessionSend := buildTestRuleScVal("usdc-allowance", false, target, delegatedSignerScVal(t, session.Address()))
	ownerDefault := buildTestRuleScVal("default", true, "", delegatedSignerScVal(t, owner.Address()))
	passkeyDefault := buildTestRuleScVal("default", true, "", externalSignerScVal(t, verifier, []byte{0xaa, 0xbb}))
	expiredSession := expiresAt(sessionSend, 10)

	tests := []struct {
		name          string
		rules         []xdr.ScVal
		signer        SignerRef
		target        string
		wantOK        bool
		wantID        uint32
		wantDiscovery ContextRuleDiscovery
	}{
		{
			name:          "two rules on one contract: picks the one listing the signer",
			rules:         []xdr.ScVal{ownerSend, sessionSend},
			signer:        delegatedSignerRef(session.Address()),
			target:        target,
			wantOK:        true,
			wantID:        1,
			wantDiscovery: ContextRuleDiscoveryMatched,
		},
		{
			name:          "contract rule lacks the signer: falls to a Default rule that lists it",
			rules:         []xdr.ScVal{sessionSend, ownerDefault},
			signer:        delegatedSignerRef(owner.Address()),
			target:        target,
			wantOK:        true,
			wantID:        1,
			wantDiscovery: ContextRuleDiscoveryDefault,
		},
		{
			name:   "signer on no rule: no fallback",
			rules:  []xdr.ScVal{ownerSend, ownerDefault},
			signer: delegatedSignerRef(session.Address()),
			target: target,
			wantOK: false,
		},
		{
			name:   "signer's only rule is expired",
			rules:  []xdr.ScVal{expiredSession},
			signer: delegatedSignerRef(session.Address()),
			target: target,
			wantOK: false,
		},
		{
			name:          "exact external key, case-insensitive hex",
			rules:         []xdr.ScVal{passkeyDefault},
			signer:        externalSignerRef(verifier, "AABB"),
			wantOK:        true,
			wantID:        0,
			wantDiscovery: ContextRuleDiscoveryDefault,
		},
		{
			name:   "same verifier, different external key",
			rules:  []xdr.ScVal{passkeyDefault},
			signer: externalSignerRef(verifier, "aabc"),
			wantOK: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			responses := []*xdr.ScVal{scValPtr(scU32(uint32(len(tc.rules))))}
			for i := range tc.rules {
				responses = append(responses, &tc.rules[i])
			}
			svc, _ := gapRulesService(t, ledgerAt(1000), responses...)

			id, discovery, ok, err := svc.FindRuleForSigner(context.Background(), testContractAddress(t), tc.signer, tc.target)
			require.NoError(t, err)
			require.Equal(t, tc.wantOK, ok)
			if tc.wantOK {
				assert.Equal(t, tc.wantID, id)
				assert.Equal(t, tc.wantDiscovery, discovery)
			}
		})
	}
}

func TestResolveSignerRule_DelegatedPicksRuleListingSigner(t *testing.T) {
	// The FeeForwarder has a rule for another signer; the delegated signer
	// is only on the Default rule. The old signer-blind lookup returned the
	// FeeForwarder rule and reported fee_rule_not_found.
	feeForwarder := testContractAddress(t)
	other, err := keypair.Random()
	require.NoError(t, err)
	otherRule := buildTestRuleScVal("fee", false, feeForwarder, delegatedSignerScVal(t, other.Address()))
	defaultRule := buildTestRuleScVal("default", true, "", delegatedSignerScVal(t, testGAddress))
	contextRules, _ := gapRulesService(t, nil, scValPtr(scU32(2)), &otherRule, &defaultRule)
	svc := newTestTransactionServiceWithContextRules(t, &fakeSorobanRPC{}, contextRules, nil)

	id, ok, err := svc.resolveSignerRule(context.Background(), testContractAddress(t), delegatedSignerRef(testGAddress), feeForwarder, "forward")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, uint32(1), id)
}

func TestResolveSignerRule_DelegatedWithoutGAddress(t *testing.T) {
	svc := newTestTransactionServiceWithContextRules(t, &fakeSorobanRPC{}, newContextRulesService(t), nil)
	_, ok, err := svc.resolveSignerRule(context.Background(), testContractAddress(t), svc.ownerSignerRef("delegated", "", "", ""), testContractAddress(t), "forward")
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestSetupSwapRules_Ed25519ExactKey(t *testing.T) {
	ownerKey := strings.Repeat("ab", 32)
	otherKey := strings.Repeat("cd", 32)

	tests := []struct {
		name          string
		requestKey    string
		wantConfigged bool
		wantErr       error
	}{
		{"owner's own key is already configured", ownerKey, true, nil},
		{"a different key is refused, not added to the owner's Default rule", otherKey, false, ErrSignerRuleNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := newTestTransactionServiceWithContextRules(t, &fakeSorobanRPC{}, nil, nil)
			ownerKeyBytes := []byte(strings.Repeat("\xab", 32))
			rule := buildTestRuleScVal("default", true, "", externalSignerScVal(t, svc.ed25519VerifierAddress, ownerKeyBytes))
			svc.contextRules = newContextRulesService(t,
				scU32(1), rule, rule, // DiscoverDefaultContextRule + RuleAtID
				scU32(1), rule, // FindRuleForSigner
			)

			result, err := svc.SetupSwapRules(context.Background(), SetupSwapRulesInput{
				SmartAccountAddress: testContractAddress(t),
				SignerType:          "ed25519",
				PublicKeyHex:        tc.requestKey,
			})
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantConfigged, result.AlreadyConfigured)
		})
	}
}

func TestContextRules_RPCErrorsPropagate(t *testing.T) {
	ctx := context.Background()
	account, target := testContractAddress(t), testContractAddress(t)
	expiring := expiresAt(buildTestRuleScVal("default", true, "", delegatedSignerScVal(t, testGAddress)), 1)
	calls := map[string]func(*ContextRulesService) error{
		"ListContextRules": func(s *ContextRulesService) error {
			_, err := s.ListContextRules(ctx, account)
			return err
		},
		"DiscoverContextRule": func(s *ContextRulesService) error {
			_, _, err := s.DiscoverContextRule(ctx, account, target)
			return err
		},
		"DiscoverDefaultContextRule": func(s *ContextRulesService) error {
			_, _, err := s.DiscoverDefaultContextRule(ctx, account)
			return err
		},
		"FindRuleForSigner": func(s *ContextRulesService) error {
			_, _, _, err := s.FindRuleForSigner(ctx, account, delegatedSignerRef(testGAddress), target)
			return err
		},
	}
	for name, call := range calls {
		t.Run(name+": count read fails", func(t *testing.T) {
			rpc := &errAfterNFakeRPC{t: t, errAfter: 1}
			require.Error(t, call(NewContextRulesService(rpc, "https://rpc.example.com", nil)))
		})
		t.Run(name+": rule read fails", func(t *testing.T) {
			rpc := &errAfterNFakeRPC{t: t, responses: []*xdr.ScVal{scValPtr(scU32(1))}, errAfter: 2}
			require.Error(t, call(NewContextRulesService(rpc, "https://rpc.example.com", nil)))
		})
		if name == "ListContextRules" {
			continue // lists without a ledger check
		}
		t.Run(name+": ledger read fails", func(t *testing.T) {
			rpc := &errAfterNFakeRPC{t: t, responses: []*xdr.ScVal{scValPtr(scU32(1)), &expiring}, errAfter: 3}
			rpc.latestLedgerFn = func(context.Context, string) (int64, error) { return 0, errors.New("rpc down") }
			require.ErrorContains(t, call(NewContextRulesService(rpc, "https://rpc.example.com", nil)), "get latest ledger")
		})
	}
}

package webapp

import (
	"bytes"
	"context"
	"math/big"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Golden values below were produced independently with
// `stellar xdr encode --type ScVal|HostFunction` (stellar-cli 27.1.0) from the
// JSON form of each value, so they check our encoding against the reference
// XDR implementation rather than against itself.
const (
	goldenAccount  = "CBZ3UK4O2F6GD242RCKVSQ6REK3T3KDG2DEABCJI7ZTT3WSJ3HEDMKHW"
	goldenTarget   = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
	goldenVerifier = "CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA"
)

func scValB64(t *testing.T, v xdr.ScVal) string {
	t.Helper()
	b64, err := xdr.MarshalBase64(v)
	require.NoError(t, err)
	return b64
}

func TestPolicyRegistry(t *testing.T) {
	session, spending := testContractAddress(t), testContractAddress(t)

	t.Run("maps kinds and addresses both ways", func(t *testing.T) {
		r, err := NewPolicyRegistry(map[PolicyKind]string{
			PolicySession:       session,
			PolicySpendingLimit: spending,
			PolicyThreshold:     "",
		})
		require.NoError(t, err)
		addr, err := r.Address(PolicySession)
		require.NoError(t, err)
		assert.Equal(t, session, addr)
		assert.Equal(t, PolicySpendingLimit, r.Kind(spending))
		assert.Equal(t, PolicyUnknown, r.Kind(testContractAddress(t)))
		_, err = r.Address(PolicyThreshold)
		assert.ErrorIs(t, err, ErrPolicyNotAvailable)
	})

	tests := []struct {
		name      string
		addresses map[PolicyKind]string
		wantErr   string
	}{
		{"unknown kind", map[PolicyKind]string{"magic": session}, "unknown policy kind"},
		{"account address", map[PolicyKind]string{PolicySession: testGAddress}, "session policy address"},
		{"garbage", map[PolicyKind]string{PolicySession: "nope"}, "session policy address"},
		{"same address twice", map[PolicyKind]string{PolicySession: session, PolicySpendingLimit: session}, "configured for both"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewPolicyRegistry(tc.addresses)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestEncodePolicyParams_Golden(t *testing.T) {
	threshold, err := encodeThresholdParams(2, 3)
	require.NoError(t, err)
	assert.Equal(t, "AAAAEQAAAAEAAAABAAAADwAAAAl0aHJlc2hvbGQAAAAAAAADAAAAAg==", scValB64(t, threshold))

	session, err := encodeSessionParams([]string{"play", "claim"})
	require.NoError(t, err)
	assert.Equal(t, "AAAAEQAAAAEAAAABAAAADwAAAAthbGxvd2VkX2ZucwAAAAAQAAAAAQAAAAIAAAAPAAAABHBsYXkAAAAPAAAABWNsYWltAAAA", scValB64(t, session))

	spending, err := encodeSpendingLimitParams(big.NewInt(1_000_000_000), 17280)
	require.NoError(t, err)
	assert.Equal(t, "AAAAEQAAAAEAAAACAAAADwAAAA5wZXJpb2RfbGVkZ2VycwAAAAAAAwAAQ4AAAAAPAAAADnNwZW5kaW5nX2xpbWl0AAAAAAAKAAAAAAAAAAAAAAAAO5rKAA==", scValB64(t, spending))

	// 2^70 exercises the high 64 bits of the i128.
	big70 := new(big.Int).Lsh(big.NewInt(1), 70)
	spendingHi, err := encodeSpendingLimitParams(big70, 1)
	require.NoError(t, err)
	assert.Equal(t, "AAAAEQAAAAEAAAACAAAADwAAAA5wZXJpb2RfbGVkZ2VycwAAAAAAAwAAAAEAAAAPAAAADnNwZW5kaW5nX2xpbWl0AAAAAAAKAAAAAAAAAEAAAAAAAAAAAA==", scValB64(t, spendingHi))
}

func TestEncodePolicyParams_Validation(t *testing.T) {
	tooMany := make([]string, maxAllowedFns+1)
	for i := range tooMany {
		tooMany[i] = "f" + strings.Repeat("x", i)
	}
	tests := []struct {
		name string
		run  func() error
	}{
		{"threshold zero", func() error { _, err := encodeThresholdParams(0, 2); return err }},
		{"threshold above signers", func() error { _, err := encodeThresholdParams(3, 2); return err }},
		{"no allowed fns", func() error { _, err := encodeSessionParams(nil); return err }},
		{"too many allowed fns", func() error { _, err := encodeSessionParams(tooMany); return err }},
		{"duplicate fn", func() error { _, err := encodeSessionParams([]string{"play", "play"}); return err }},
		{"fn with a dash", func() error { _, err := encodeSessionParams([]string{"do-thing"}); return err }},
		{"fn over 32 chars", func() error { _, err := encodeSessionParams([]string{strings.Repeat("a", 33)}); return err }},
		{"zero limit", func() error { _, err := encodeSpendingLimitParams(big.NewInt(0), 10); return err }},
		{"negative limit", func() error { _, err := encodeSpendingLimitParams(big.NewInt(-5), 10); return err }},
		{"nil limit", func() error { _, err := encodeSpendingLimitParams(nil, 10); return err }},
		{"limit above i128", func() error {
			_, err := encodeSpendingLimitParams(new(big.Int).Lsh(big.NewInt(1), 127), 10)
			return err
		}},
		{"zero period", func() error { _, err := encodeSpendingLimitParams(big.NewInt(1), 0); return err }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorIs(t, tc.run(), ErrInvalidRuleParams)
		})
	}

	t.Run("boundaries accepted", func(t *testing.T) {
		_, err := encodeThresholdParams(2, 2)
		require.NoError(t, err)
		_, err = encodeSessionParams([]string{strings.Repeat("a", 32), "A_1"})
		require.NoError(t, err)
		_, err = encodeSpendingLimitParams(maxI128, 1)
		require.NoError(t, err)
	})
}

func TestSortedPolicyMap_OrdersByContractID(t *testing.T) {
	addrs := []string{testContractAddress(t), testContractAddress(t), testContractAddress(t), testContractAddress(t)}
	in := map[string]xdr.ScVal{}
	for _, a := range addrs {
		in[a] = scU32(1)
	}
	m, err := sortedPolicyMap(in)
	require.NoError(t, err)
	entries := **m.Map
	require.Len(t, entries, len(addrs))
	for i := 1; i < len(entries); i++ {
		prev, cur := entries[i-1].Key.Address.ContractId, entries[i].Key.Address.ContractId
		assert.Negative(t, bytes.Compare(prev[:], cur[:]), "entry %d out of order", i)
	}

	_, err = sortedPolicyMap(map[string]xdr.ScVal{testGAddress: scU32(1)})
	assert.ErrorIs(t, err, ErrInvalidRuleParams)
}

func TestBuildAddContextRule_Golden(t *testing.T) {
	ctxType, err := buildCallContractContextType(goldenTarget)
	require.NoError(t, err)
	signer, err := buildExternalSignerScVal(goldenVerifier, bytes.Repeat([]byte{0xab}, 32))
	require.NoError(t, err)
	params, err := encodeSessionParams([]string{"play"})
	require.NoError(t, err)
	validUntil := uint32(5000)

	fn, err := buildAddContextRule(goldenAccount, NewContextRule{
		ContextType: ctxType,
		Name:        "session-game",
		ValidUntil:  &validUntil,
		Signers:     []xdr.ScVal{signer},
		Policies:    map[string]xdr.ScVal{goldenTarget: params},
	})
	require.NoError(t, err)
	b64, err := xdr.MarshalBase64(fn)
	require.NoError(t, err)
	assert.Equal(t, "AAAAAAAAAAFzuiuO0Xxh65qIlVlD0SK3Pahm0MgAiSj+Zz3aSdnINgAAABBhZGRfY29udGV4dF9ydWxlAAAABQAAABAAAAABAAAAAgAAAA8AAAAMQ2FsbENvbnRyYWN0AAAAEgAAAAHXkotywnA8z+r365/0701QSlWouXn8m0UOoshCtNHOYQAAAA4AAAAMc2Vzc2lvbi1nYW1lAAAAAwAAE4gAAAAQAAAAAQAAAAEAAAAQAAAAAQAAAAMAAAAPAAAACEV4dGVybmFsAAAAEgAAAAEltPzYWa7C+mNIQ4xImzw8EMmLbSG+T9PLMMtolT75dwAAAA0AAAAgq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6sAAAARAAAAAQAAAAEAAAASAAAAAdeSi3LCcDzP6vfrn/TvTVBKVai5efybRQ6iyEK00c5hAAAAEQAAAAEAAAABAAAADwAAAAthbGxvd2VkX2ZucwAAAAAQAAAAAQAAAAEAAAAPAAAABHBsYXk=", b64)
}

func TestBuildAddContextRule_Guardrails(t *testing.T) {
	signer := func(b byte) xdr.ScVal {
		v, err := buildExternalSignerScVal(goldenVerifier, []byte{b})
		require.NoError(t, err)
		return v
	}
	manySigners := make([]xdr.ScVal, maxRuleSigners+1)
	for i := range manySigners {
		manySigners[i] = signer(byte(i))
	}
	manyPolicies := map[string]xdr.ScVal{}
	for i := 0; i <= maxRulePolicies; i++ {
		manyPolicies[testContractAddress(t)] = scU32(1)
	}
	bigKey, err := buildExternalSignerScVal(goldenVerifier, make([]byte, maxExternalKeyBytes+1))
	require.NoError(t, err)

	tests := []struct {
		name string
		rule NewContextRule
	}{
		{"name over 20 bytes", NewContextRule{Name: strings.Repeat("é", 11), Signers: []xdr.ScVal{signer(1)}}},
		{"too many signers", NewContextRule{Name: "r", Signers: manySigners}},
		{"duplicate signer", NewContextRule{Name: "r", Signers: []xdr.ScVal{signer(1), signer(1)}}},
		{"external key too large", NewContextRule{Name: "r", Signers: []xdr.ScVal{bigKey}}},
		{"not a signer", NewContextRule{Name: "r", Signers: []xdr.ScVal{scU32(1)}}},
		{"too many policies", NewContextRule{Name: "r", Signers: []xdr.ScVal{signer(1)}, Policies: manyPolicies}},
		{"no signer and no policy", NewContextRule{Name: "r"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.rule.ContextType = buildDefaultContextType()
			_, err := buildAddContextRule(goldenAccount, tc.rule)
			assert.ErrorIs(t, err, ErrInvalidRuleParams)
		})
	}

	t.Run("bad account", func(t *testing.T) {
		_, err := buildAddContextRule("nope", NewContextRule{ContextType: buildDefaultContextType(), Name: "r", Signers: []xdr.ScVal{signer(1)}})
		require.Error(t, err)
	})
}

func TestValidateSignerShape(t *testing.T) {
	delegated, err := buildDelegatedSignerScVal(testGAddress)
	require.NoError(t, err)
	verifier, err := scAddress(goldenVerifier)
	require.NoError(t, err)
	tests := []struct {
		name    string
		signer  xdr.ScVal
		wantErr bool
	}{
		{"delegated", delegated, false},
		{"delegated without address", scVec(scSymbol("Delegated")), true},
		{"external without key", scVec(scSymbol("External"), verifier), true},
		{"external empty key", scVec(scSymbol("External"), verifier, scBytes(nil)), true},
		{"unknown kind", scVec(scSymbol("Native"), verifier), true},
		{"empty vec", scVec(), true},
		{"first element not a symbol", scVec(scU32(1)), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSignerShape(tc.signer)
			if tc.wantErr {
				assert.ErrorIs(t, err, ErrInvalidRuleParams)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func invokeArgs(t *testing.T, fn xdr.HostFunction) (string, string, []xdr.ScVal) {
	t.Helper()
	require.NotNil(t, fn.InvokeContract)
	contract, err := fn.InvokeContract.ContractAddress.String()
	require.NoError(t, err)
	return contract, string(fn.InvokeContract.FunctionName), fn.InvokeContract.Args
}

func TestAccountAdminBuilders(t *testing.T) {
	delegated, err := buildDelegatedSignerScVal(testGAddress)
	require.NoError(t, err)
	until := uint32(99)
	policy := testContractAddress(t)
	policyVal, err := scAddress(policy)
	require.NoError(t, err)

	build := func(f func() (xdr.HostFunction, error)) xdr.HostFunction {
		fn, err := f()
		require.NoError(t, err)
		return fn
	}
	tests := []struct {
		name     string
		fn       xdr.HostFunction
		wantFn   string
		wantArgs []xdr.ScVal
	}{
		{"remove rule", build(func() (xdr.HostFunction, error) { return buildRemoveContextRule(goldenAccount, 3) }),
			"remove_context_rule", []xdr.ScVal{scU32(3)}},
		{"set expiry", build(func() (xdr.HostFunction, error) { return buildUpdateValidUntil(goldenAccount, 3, &until) }),
			"update_context_rule_valid_until", []xdr.ScVal{scU32(3), scU32(99)}},
		{"clear expiry", build(func() (xdr.HostFunction, error) { return buildUpdateValidUntil(goldenAccount, 3, nil) }),
			"update_context_rule_valid_until", []xdr.ScVal{scU32(3), scVoid()}},
		{"rename", build(func() (xdr.HostFunction, error) { return buildUpdateRuleName(goldenAccount, 3, "x") }),
			"update_context_rule_name", []xdr.ScVal{scU32(3), scString("x")}},
		{"add policy", build(func() (xdr.HostFunction, error) { return buildAddPolicy(goldenAccount, 3, policy, scU32(7)) }),
			"add_policy", []xdr.ScVal{scU32(3), policyVal, scU32(7)}},
		{"remove policy", build(func() (xdr.HostFunction, error) { return buildRemovePolicy(goldenAccount, 3, 8) }),
			"remove_policy", []xdr.ScVal{scU32(3), scU32(8)}},
		{"add signer", build(func() (xdr.HostFunction, error) { return buildAddSigner(goldenAccount, 3, delegated) }),
			"add_signer", []xdr.ScVal{scU32(3), delegated}},
		{"batch add signer", build(func() (xdr.HostFunction, error) {
			return buildBatchAddSigner(goldenAccount, 3, []xdr.ScVal{delegated})
		}), "batch_add_signer", []xdr.ScVal{scU32(3), scVec(delegated)}},
		{"remove signer", build(func() (xdr.HostFunction, error) { return buildRemoveSigner(goldenAccount, 3, 12) }),
			"remove_signer", []xdr.ScVal{scU32(3), scU32(12)}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			contract, fn, args := invokeArgs(t, tc.fn)
			assert.Equal(t, goldenAccount, contract)
			assert.Equal(t, tc.wantFn, fn)
			require.Len(t, args, len(tc.wantArgs))
			for i := range args {
				assert.True(t, scValEqual(tc.wantArgs[i], args[i]), "arg %d", i)
			}
		})
	}

	failures := []struct {
		name string
		run  func() error
	}{
		{"rename too long", func() error { _, err := buildUpdateRuleName(goldenAccount, 1, strings.Repeat("a", 21)); return err }},
		{"add policy with account address", func() error { _, err := buildAddPolicy(goldenAccount, 1, testGAddress, scU32(1)); return err }},
		{"add malformed signer", func() error { _, err := buildAddSigner(goldenAccount, 1, scU32(1)); return err }},
		{"batch add nothing", func() error { _, err := buildBatchAddSigner(goldenAccount, 1, nil); return err }},
		{"batch add duplicate", func() error {
			_, err := buildBatchAddSigner(goldenAccount, 1, []xdr.ScVal{delegated, delegated})
			return err
		}},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorIs(t, tc.run(), ErrInvalidRuleParams)
		})
	}

	for name, run := range map[string]func() error{
		"remove rule":   func() error { _, err := buildRemoveContextRule("nope", 1); return err },
		"update expiry": func() error { _, err := buildUpdateValidUntil("nope", 1, nil); return err },
		"rename":        func() error { _, err := buildUpdateRuleName("nope", 1, "a"); return err },
		"add policy":    func() error { _, err := buildAddPolicy("nope", 1, policy, scU32(1)); return err },
		"remove policy": func() error { _, err := buildRemovePolicy("nope", 1, 1); return err },
		"add signer":    func() error { _, err := buildAddSigner("nope", 1, delegated); return err },
		"batch add":     func() error { _, err := buildBatchAddSigner("nope", 1, []xdr.ScVal{delegated}); return err },
		"remove signer": func() error { _, err := buildRemoveSigner("nope", 1, 1); return err },
		"add rule policy": func() error {
			_, err := buildAddContextRule("nope", NewContextRule{Name: "a", Policies: map[string]xdr.ScVal{policy: scU32(1)}})
			return err
		},
	} {
		t.Run("bad account: "+name, func(t *testing.T) { require.Error(t, run()) })
	}
}

func TestPolicySetters(t *testing.T) {
	policy := testContractAddress(t)
	signerA := delegatedSignerScVal(t, testGAddress)
	raw := withRuleFields(buildTestRuleScVal("multisig", true, "", signerA), scMapEntry("signer_ids", scVec(scU32(0))))
	rule := parseContextRuleSummary(0, raw)
	accountVal, err := scAddress(goldenAccount)
	require.NoError(t, err)

	t.Run("set_threshold passes the whole rule", func(t *testing.T) {
		fn, err := buildSetThreshold(policy, 1, rule, goldenAccount)
		require.NoError(t, err)
		contract, name, args := invokeArgs(t, fn)
		assert.Equal(t, policy, contract)
		assert.Equal(t, "set_threshold", name)
		require.Len(t, args, 3)
		assert.True(t, scValEqual(scU32(1), args[0]))
		assert.True(t, scValEqual(raw, args[1]))
		assert.True(t, scValEqual(accountVal, args[2]))
	})

	t.Run("set_spending_limit passes the whole rule", func(t *testing.T) {
		fn, err := buildSetSpendingLimit(policy, big.NewInt(500), rule, goldenAccount)
		require.NoError(t, err)
		_, name, args := invokeArgs(t, fn)
		assert.Equal(t, "set_spending_limit", name)
		assert.True(t, scValEqual(scI128(0, 500), args[0]))
		assert.True(t, scValEqual(raw, args[1]))
	})

	failures := []struct {
		name string
		run  func() error
	}{
		{"threshold above signers", func() error { _, err := buildSetThreshold(policy, 2, rule, goldenAccount); return err }},
		{"threshold zero", func() error { _, err := buildSetThreshold(policy, 0, rule, goldenAccount); return err }},
		{"zero limit", func() error { _, err := buildSetSpendingLimit(policy, big.NewInt(0), rule, goldenAccount); return err }},
		{"policy not a contract", func() error { _, err := buildSetThreshold(testGAddress, 1, rule, goldenAccount); return err }},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) { assert.ErrorIs(t, tc.run(), ErrInvalidRuleParams) })
	}

	t.Run("rule not read from chain", func(t *testing.T) {
		_, err := buildSetThreshold(policy, 1, ContextRuleSummary{Signers: rule.Signers}, goldenAccount)
		require.ErrorContains(t, err, "not read from chain")
	})
	t.Run("bad account", func(t *testing.T) {
		_, err := buildSetThreshold(policy, 1, rule, "nope")
		require.Error(t, err)
	})
}

func spendingDataScVal(limit, total int64, period uint32, entries ...[2]int64) xdr.ScVal {
	history := make([]xdr.ScVal, 0, len(entries))
	for _, e := range entries {
		history = append(history, scMap(
			scMapEntry("amount", scI128(0, uint64(e[0]))),
			scMapEntry("ledger_sequence", scU32(uint32(e[1]))),
		))
	}
	return scMap(
		scMapEntry("cached_total_spent", scI128(0, uint64(total))),
		scMapEntry("period_ledgers", scU32(period)),
		scMapEntry("spending_history", scVec(history...)),
		scMapEntry("spending_limit", scI128(0, uint64(limit))),
	)
}

func TestPolicyReader(t *testing.T) {
	ctx := context.Background()
	policy, account := testContractAddress(t), testContractAddress(t)
	reader := func(responses ...*xdr.ScVal) *PolicyReader {
		return NewPolicyReader(&simulateReadFakeRPC{t: t, responses: responses}, "https://rpc.example.com")
	}

	t.Run("threshold", func(t *testing.T) {
		got, err := reader(scValPtr(scU32(2))).GetThreshold(ctx, policy, 0, account)
		require.NoError(t, err)
		assert.Equal(t, uint32(2), got)
	})
	t.Run("allowed fns", func(t *testing.T) {
		got, err := reader(scValPtr(scVec(scSymbol("play"), scSymbol("claim")))).GetAllowedFns(ctx, policy, 4, account)
		require.NoError(t, err)
		assert.Equal(t, []string{"play", "claim"}, got)
	})
	t.Run("spending limit data", func(t *testing.T) {
		val := spendingDataScVal(100, 70, 10, [2]int64{30, 5}, [2]int64{40, 12})
		got, err := reader(&val).GetSpendingLimitData(ctx, policy, 4, account)
		require.NoError(t, err)
		assert.Equal(t, int64(100), got.SpendingLimit.Int64())
		assert.Equal(t, int64(70), got.CachedTotalSpent.Int64())
		assert.Equal(t, uint32(10), got.PeriodLedgers)
		require.Len(t, got.History, 2)
		// At ledger 15 the cutoff is 5: the entry at ledger 5 has aged out,
		// though the stored total still counts it.
		assert.Equal(t, int64(40), got.SpentInWindow(15).Int64())
		assert.Equal(t, int64(70), got.SpentInWindow(14).Int64())
		assert.Equal(t, int64(70), got.SpentInWindow(3).Int64())
	})

	errs := []struct {
		name string
		val  *xdr.ScVal
		run  func(*PolicyReader) error
	}{
		{"not installed", nil, func(r *PolicyReader) error { _, err := r.GetThreshold(ctx, policy, 0, account); return err }},
		{"threshold wrong type", scValPtr(scString("2")), func(r *PolicyReader) error { _, err := r.GetThreshold(ctx, policy, 0, account); return err }},
		{"fns wrong type", scValPtr(scU32(1)), func(r *PolicyReader) error { _, err := r.GetAllowedFns(ctx, policy, 0, account); return err }},
		{"fns entry wrong type", scValPtr(scVec(scU32(1))), func(r *PolicyReader) error { _, err := r.GetAllowedFns(ctx, policy, 0, account); return err }},
		{"spending missing fields", scValPtr(scMap()), func(r *PolicyReader) error {
			_, err := r.GetSpendingLimitData(ctx, policy, 0, account)
			return err
		}},
		{"spending bad entry", scValPtr(scMap(
			scMapEntry("cached_total_spent", scI128(0, 0)),
			scMapEntry("period_ledgers", scU32(1)),
			scMapEntry("spending_history", scVec(scMap(scMapEntry("amount", scI128(0, 1))))),
			scMapEntry("spending_limit", scI128(0, 1)),
		)), func(r *PolicyReader) error {
			_, err := r.GetSpendingLimitData(ctx, policy, 0, account)
			return err
		}},
	}
	for _, tc := range errs {
		t.Run(tc.name, func(t *testing.T) { require.Error(t, tc.run(reader(tc.val))) })
	}
	t.Run("bad account", func(t *testing.T) {
		_, err := reader().GetThreshold(ctx, policy, 0, "nope")
		require.Error(t, err)
	})
}

func TestParseSpendingLimitData_Malformed(t *testing.T) {
	entry := func(fields ...xdr.ScMapEntry) xdr.ScVal { return scMap(fields...) }
	base := func(drop string, history xdr.ScVal) xdr.ScVal {
		var fields []xdr.ScMapEntry
		for _, f := range []xdr.ScMapEntry{
			scMapEntry("cached_total_spent", scI128(0, 0)),
			scMapEntry("period_ledgers", scU32(100)),
			scMapEntry("spending_history", history),
			scMapEntry("spending_limit", scI128(0, 10)),
		} {
			if string(*f.Key.Sym) != drop {
				fields = append(fields, f)
			}
		}
		return scMap(fields...)
	}
	tests := []struct {
		name    string
		val     xdr.ScVal
		wantErr string
	}{
		{"no limit", base("spending_limit", scVec()), "missing i128 spending_limit"},
		{"no total", base("cached_total_spent", scVec()), "missing i128 cached_total_spent"},
		{"no period", base("period_ledgers", scVec()), "missing period_ledgers"},
		{"no history", base("spending_history", scVec()), "missing spending_history"},
		{"entry without amount", base("", scVec(entry(scMapEntry("ledger_sequence", scU32(1))))), "missing i128 amount"},
		{"entry without ledger", base("", scVec(entry(scMapEntry("amount", scI128(0, 1))))), "entry missing ledger_sequence"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseSpendingLimitData(tc.val)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

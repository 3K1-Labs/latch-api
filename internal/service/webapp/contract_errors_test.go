package webapp

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/latch/backend/internal/service"
	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// simFailure is the shape soroban-rpc reports a contract panic in.
func simFailure(code int) string {
	return fmt.Sprintf("HostError: Error(Contract, #%d)\n\nEvent log (newest first):\n   0: [Diagnostic Event] contract:CA..., topics:[error, Error(Contract, #%d)], data:\"escalating error to panic\"", code, code)
}

func TestSimulationError(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		msg      string
		want     error
		reindex  bool
		contains string
	}{
		{simFailure(3000), ErrContextRuleNotFound, false, ""},
		{simFailure(3002), ErrRulesChanged, true, ""},
		{simFailure(3016), ErrRulesChanged, true, ""},
		{simFailure(3005), ErrRuleExpiryInvalid, false, ""},
		{simFailure(3007), ErrRuleExists, false, ""},
		{simFailure(3009), ErrRuleExists, false, ""},
		{simFailure(3010), ErrRuleLimitReached, false, ""},
		{simFailure(3011), ErrRuleLimitReached, false, ""},
		{simFailure(3004), ErrInvalidRuleParams, false, ""},
		{simFailure(3015), ErrInvalidRuleParams, false, ""},
		{simFailure(3014), nil, false, "contract error #3014"},
		{simFailure(7), nil, false, "contract error #7"},
		{"HostError: Error(Auth, InvalidAction)", nil, false, "Error(Auth, InvalidAction)"},
		{"Error(Contract, #99999999999999999999)", nil, false, "99999999999999999999"},
	}
	for _, tc := range tests {
		t.Run(tc.msg[:min(len(tc.msg), 40)], func(t *testing.T) {
			idx := &countingIndexer{}
			s := &TransactionService{indexer: idx}
			err := s.simulationError(ctx, testContractAddress(t), "simulation failed", tc.msg)
			require.Error(t, err)
			var ce *ContractError
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				require.ErrorAs(t, err, &ce)
			} else {
				assert.False(t, errors.As(err, &ce), "not a typed contract error")
				assert.ErrorContains(t, err, tc.contains)
			}
			assert.Equal(t, map[bool]int{true: 1, false: 0}[tc.reindex], idx.calls)
		})
	}

	t.Run("a failed re-index still answers rules_changed", func(t *testing.T) {
		s := &TransactionService{indexer: &countingIndexer{err: errors.New("rpc down")}}
		require.ErrorIs(t, s.simulationError(ctx, testContractAddress(t), "x", simFailure(3002)), ErrRulesChanged)
	})
	t.Run("no indexer or no account", func(t *testing.T) {
		require.ErrorIs(t, (&TransactionService{}).simulationError(ctx, testContractAddress(t), "x", simFailure(3002)), ErrRulesChanged)
		idx := &countingIndexer{}
		require.ErrorIs(t, (&TransactionService{indexer: idx}).simulationError(ctx, "", "x", simFailure(3002)), ErrRulesChanged)
		assert.Zero(t, idx.calls)
	})
}

func TestAuthEntriesAccount(t *testing.T) {
	wallet := testContractAddress(t)
	source := xdr.SorobanAuthorizationEntry{Credentials: xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount}}
	g := sampleAuthEntry(t, testGAddress, 1, 0, "transfer")
	assert.Equal(t, wallet, authEntriesAccount([]xdr.SorobanAuthorizationEntry{source, g, sampleAuthEntry(t, wallet, 1, 0, "transfer")}))
	assert.Empty(t, authEntriesAccount([]xdr.SorobanAuthorizationEntry{source, g}))
}

// A submit whose rule was removed after the build answers rules_changed.
func TestSubmit_RuleRemovedAfterBuild(t *testing.T) {
	wallet := testContractAddress(t)
	rpc := noBundlerRPC(t, &fakeSorobanRPC{
		simulateFn: func(context.Context, string, string, service.RPCResourceConfig) (*service.SimulateResult, error) {
			return &service.SimulateResult{Error: simFailure(3002)}, nil
		},
	})
	g := gaslessSuccess("unused")
	svc, bundlerG := newGaslessTransactionService(t, rpc, g)
	idx := &countingIndexer{}
	svc.indexer = idx
	entries := []xdr.SorobanAuthorizationEntry{sampleAuthEntry(t, wallet, 3, 500, "add_signer")}

	_, err := svc.SubmitAuthEntries(context.Background(), submitEnvelope(t, bundlerG, wallet, "add_signer"), entries)
	require.ErrorIs(t, err, ErrRulesChanged)
	assert.Equal(t, 1, idx.calls, "the account is re-indexed before answering")
	assert.Empty(t, g.calls)
}

// F18: Latch only sponsors a call for the wallet that authorizes it.
func TestSubmit_SponsoredWalletMustMatchAuth(t *testing.T) {
	wallet, other := testContractAddress(t), testContractAddress(t)
	rpc := noBundlerRPC(t, &fakeSorobanRPC{simulateFn: simulateOK(t)})
	g := gaslessSuccess("unused")
	svc, bundlerG := newGaslessTransactionService(t, rpc, g)

	entries := []xdr.SorobanAuthorizationEntry{sampleAuthEntry(t, other, 3, 500, "add_signer")}
	_, err := svc.SubmitAuthEntries(context.Background(), submitEnvelope(t, bundlerG, wallet, "add_signer"), entries)
	require.ErrorIs(t, err, ErrSponsoredWalletMismatch)
	assert.Empty(t, g.calls, "nothing is sponsored")

	_, err = svc.SubmitBatchAuthEntries(context.Background(), submitEnvelope(t, bundlerG, wallet, "add_signer"), entries)
	require.ErrorIs(t, err, ErrSponsoredWalletMismatch)
	assert.Empty(t, g.calls)

	require.NoError(t, checkSponsoredWallet(wallet, []xdr.SorobanAuthorizationEntry{sampleAuthEntry(t, wallet, 1, 0, "x")}))
	require.NoError(t, checkSponsoredWallet(wallet, nil))
}

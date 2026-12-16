package webapp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/latch/backend/internal/metrics"
	"github.com/latch/backend/internal/service"
	"github.com/stellar/go-stellar-sdk/txnbuild"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// gaslessSubmitter is what this package needs from service.GaslessService:
// latch-relayer-gasless sources sponsored transactions on its channel
// accounts and pays their fees by fee-bump, so the bundler's single
// sequence number is no longer in their path (issue #110).
type gaslessSubmitter interface {
	Submit(ctx context.Context, sub service.GaslessSubmission) (service.GaslessRecord, error)
}

// sponsoredWalletFunctions are the smart-account calls Latch pays for: a
// new wallet's setup and the owner's rule and signer changes. They must
// match the gasless deployment's SPONSORED_CALLS ("wallet:<fn>"), which
// refuses anything else; the factory's create_account and the policy
// setters below are the remaining entries there.
var sponsoredWalletFunctions = map[string]bool{
	"add_context_rule":                true,
	"add_signer":                      true,
	"remove_context_rule":             true,
	"remove_signer":                   true,
	"add_policy":                      true,
	"remove_policy":                   true,
	"update_context_rule_valid_until": true,
	"update_context_rule_name":        true,
}

// sponsoredPolicyFunctions are the policy-contract calls Latch pays for, by
// policy kind. The gasless deployment lists each as "<POLICY>:<fn>" with
// the policy's own address. Their last argument is the wallet they change.
var sponsoredPolicyFunctions = map[PolicyKind]string{
	PolicyThreshold:     "set_threshold",
	PolicySpendingLimit: "set_spending_limit",
}

// sponsoredCall reports whether fn is a call Latch pays for, and the wallet
// it is for: a sponsored call on the wallet's own contract, or a sponsored
// setter on a registered policy contract naming the wallet.
func (s *TransactionService) sponsoredCall(fn xdr.HostFunction) (string, bool) {
	if wallet, ok := sponsoredWallet(fn); ok {
		return wallet, true
	}
	if fn.Type != xdr.HostFunctionTypeHostFunctionTypeInvokeContract || fn.InvokeContract == nil {
		return "", false
	}
	call := fn.InvokeContract
	contract, err := call.ContractAddress.String()
	if err != nil {
		return "", false
	}
	if want, ok := sponsoredPolicyFunctions[s.registry.Kind(contract)]; !ok || want != string(call.FunctionName) || len(call.Args) != 3 {
		return "", false
	}
	walletArg := call.Args[2]
	if walletArg.Type != xdr.ScValTypeScvAddress || walletArg.Address == nil || walletArg.Address.Type != xdr.ScAddressTypeScAddressTypeContract {
		return "", false
	}
	wallet, err := walletArg.Address.String()
	if err != nil {
		return "", false
	}
	return wallet, true
}

// ErrSponsoredWalletMismatch is returned when a sponsored call names one
// wallet but is authorized for another: Latch only pays for a wallet's own
// rule changes.
var ErrSponsoredWalletMismatch = errors.New("the sponsored call names a different smart account than the one authorizing it")

// checkSponsoredWallet ties a sponsored call to the account authorizing it:
// the wallet the call names (the contract itself, or a policy setter's
// smart_account argument) must be the account in its auth entries. With no
// account entry there is nothing to compare; enforce-mode simulation has
// already refused a call that needed one.
func checkSponsoredWallet(wallet string, entries []xdr.SorobanAuthorizationEntry) error {
	if account := authEntriesAccount(entries); account != "" && account != wallet {
		return fmt.Errorf("%w: call names %s, auth is for %s", ErrSponsoredWalletMismatch, wallet, account)
	}
	return nil
}

// IsSponsoredRuleChange reports whether txXdrB64 is a single sponsored rule
// change: an admin call on a wallet's own contract, or a registered policy's
// setter naming a wallet. Neither contract can be listed in the mobile
// relay's static allowlist (every wallet is its own contract), so the relay
// lets these through; submit still re-simulates and checks their auth.
func (s *TransactionService) IsSponsoredRuleChange(txXdrB64 string) bool {
	var env xdr.TransactionEnvelope
	if err := xdr.SafeUnmarshalBase64(txXdrB64, &env); err != nil {
		return false
	}
	if env.V1 == nil || len(env.V1.Tx.Operations) != 1 {
		return false
	}
	op := env.V1.Tx.Operations[0]
	if op.Body.Type != xdr.OperationTypeInvokeHostFunction || op.Body.InvokeHostFunctionOp == nil {
		return false
	}
	_, ok := s.sponsoredCall(op.Body.InvokeHostFunctionOp.HostFunction)
	return ok
}

// ErrKeyMustPayOwnFees is returned when a submission is authorized by a
// session or allowance rule. Those keys can't pay fees through forward()
// (their rules don't cover the FeeForwarder or approve), and Latch doesn't
// pay for them: their transactions must be submitted and paid for outside
// Latch.
var ErrKeyMustPayOwnFees = errors.New("transactions authorized by a session or allowance key are not paid for by Latch")

// refuseKeyAuthorized refuses entries whose signatures select a session or
// allowance rule. It reads each named rule from chain, so it only runs when
// those policy kinds are configured; otherwise no rule can be recognised as
// one.
func (s *TransactionService) refuseKeyAuthorized(ctx context.Context, entries []xdr.SorobanAuthorizationEntry) error {
	if _, err := s.registry.Address(PolicySession); err != nil {
		if _, err := s.registry.Address(PolicySpendingLimit); err != nil {
			return nil
		}
	}
	for _, e := range entries {
		ids := contextRuleIDsFromSmartAccountAuthEntry(e)
		if len(ids) == 0 {
			continue
		}
		account, ok := addressStringFromCredentials(e)
		if !ok {
			continue
		}
		if _, err := contractIDFromAddress(account); err != nil {
			continue // only smart accounts have context rules
		}
		seen := map[uint32]bool{}
		for _, id := range ids {
			if seen[id] {
				continue
			}
			seen[id] = true
			rule, found, err := s.contextRules.RuleAtID(ctx, account, id)
			if err != nil {
				return fmt.Errorf("read context rule %d of %s: %w", id, account, err)
			}
			if !found {
				continue
			}
			for _, p := range rule.Policies {
				if k := s.registry.Kind(p); k == PolicySession || k == PolicySpendingLimit {
					return ErrKeyMustPayOwnFees
				}
			}
		}
	}
	return nil
}

// sponsoredWallet reports whether fn is a sponsored call on a wallet's own
// contract, and returns that wallet's C-address.
func sponsoredWallet(fn xdr.HostFunction) (string, bool) {
	if fn.Type != xdr.HostFunctionTypeHostFunctionTypeInvokeContract || fn.InvokeContract == nil {
		return "", false
	}
	if !sponsoredWalletFunctions[string(fn.InvokeContract.FunctionName)] {
		return "", false
	}
	wallet, err := fn.InvokeContract.ContractAddress.String()
	if err != nil {
		return "", false
	}
	return wallet, true
}

// gaslessRequestID derives the idempotency key from what is being
// submitted, so a retried request (a mobile network blip, a client retry
// after a 503 "pending") returns the first submission's outcome and is never
// paid for twice.
func gaslessRequestID(fn xdr.HostFunction, entries []xdr.SorobanAuthorizationEntry) (string, error) {
	h := sha256.New()
	b, err := fn.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("marshal host function: %w", err)
	}
	h.Write(b)
	for i, e := range entries {
		b, err := e.MarshalBinary()
		if err != nil {
			return "", fmt.Errorf("marshal auth entry %d: %w", i, err)
		}
		h.Write(b)
	}
	return "latch_" + hex.EncodeToString(h.Sum(nil))[:40], nil
}

// submitSponsored hands fn, with its signed auth entries, to the gasless
// service in sponsored mode on behalf of wallet.
func submitSponsored(ctx context.Context, gasless gaslessSubmitter, wallet string, fn xdr.HostFunction, entries []xdr.SorobanAuthorizationEntry) (SubmitResult, error) {
	function := "unknown"
	if fn.InvokeContract != nil {
		function = string(fn.InvokeContract.FunctionName)
	}
	metrics.SponsoredAdminCallsTotal.WithLabelValues(function).Inc()
	return submitGasless(ctx, gasless, service.GaslessModeSponsored, wallet, fn, entries)
}

// submitGasless hands fn, with its signed auth entries, to the gasless
// service in mode on behalf of wallet. The envelope's source, sequence and
// fee are placeholders: the service re-sources it onto a channel account
// and re-simulates.
func submitGasless(ctx context.Context, gasless gaslessSubmitter, mode, wallet string, fn xdr.HostFunction, entries []xdr.SorobanAuthorizationEntry) (SubmitResult, error) {
	if gasless == nil {
		return SubmitResult{}, service.ErrGaslessNotConfigured
	}
	reqID, err := gaslessRequestID(fn, entries)
	if err != nil {
		return SubmitResult{}, err
	}
	tx, err := txnbuild.NewTransaction(txnbuild.TransactionParams{
		SourceAccount: &txnbuild.SimpleAccount{AccountID: simDummySourceAccount, Sequence: 0},
		Operations: []txnbuild.Operation{&txnbuild.InvokeHostFunction{
			HostFunction:  fn,
			Auth:          entries,
			SourceAccount: simDummySourceAccount,
		}},
		BaseFee:              txnbuild.MinBaseFee,
		Preconditions:        txnbuild.Preconditions{TimeBounds: txnbuild.NewTimeout(buildTimeoutSeconds)},
		IncrementSequenceNum: true,
	})
	if err != nil {
		return SubmitResult{}, fmt.Errorf("build gasless envelope: %w", err)
	}
	envelope, err := tx.Base64()
	if err != nil {
		return SubmitResult{}, fmt.Errorf("encode gasless envelope: %w", err)
	}

	rec, err := gasless.Submit(ctx, service.GaslessSubmission{
		RequestID:   reqID,
		Wallet:      wallet,
		Mode:        mode,
		Transaction: envelope,
	})
	if errors.Is(err, service.ErrGaslessPending) && rec.TxHash != "" {
		// Sent but not yet confirmed: the same outcome the bundler path
		// reports when its confirmation poll runs out.
		return SubmitResult{Hash: rec.TxHash, Status: service.RPCStatusPending}, nil
	}
	if err != nil {
		return SubmitResult{}, fmt.Errorf("gasless submit %s: %w", reqID, err)
	}
	return SubmitResult{Hash: rec.TxHash, Status: service.RPCStatusSuccess}, nil
}

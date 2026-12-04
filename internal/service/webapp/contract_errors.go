package webapp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"

	"github.com/latch/backend/internal/metrics"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// Errors decoded from a smart-account contract failure reported by
// simulation (context-rules guide §13.2). The other codes reuse the rule
// admin errors: ErrContextRuleNotFound, ErrRuleExpiryInvalid, ErrRuleExists
// and ErrInvalidRuleParams.
var (
	// ErrRulesChanged: the rule the transaction names was removed, changed
	// or no longer authorizes the signer. The client rebuilds.
	ErrRulesChanged = errors.New("the account's rules changed since this transaction was built; rebuild it")
	// ErrRuleLimitReached: the account already holds the most rules, signers
	// or policies the contract allows.
	ErrRuleLimitReached = errors.New("the account has reached its limit of rules, signers or policies")
)

// ContractError is a smart-account contract failure from simulation, with
// Kind the typed error its code maps to. Handlers map Kind to a response.
type ContractError struct {
	Code int
	Kind error
}

func (e *ContractError) Error() string {
	return fmt.Sprintf("%s (contract error #%d)", e.Kind, e.Code)
}

func (e *ContractError) Unwrap() error { return e.Kind }

var contractErrorPattern = regexp.MustCompile(`Error\(Contract, #(\d+)\)`)

// contractErrorKind maps a smart-account contract error code to its typed
// error, or nil for a code with no client meaning. 3014 is a call the
// contract considers malformed: latch-api built it, so it stays an internal
// error.
func contractErrorKind(code int) error {
	switch code {
	case 3000:
		return ErrContextRuleNotFound
	case 3002, 3016:
		return ErrRulesChanged
	case 3005:
		return ErrRuleExpiryInvalid
	case 3007, 3009:
		return ErrRuleExists
	case 3010, 3011:
		return ErrRuleLimitReached
	case 3004, 3015:
		return ErrInvalidRuleParams
	default:
		return nil
	}
}

// simulationError wraps a failed simulation's message. When it names a
// known contract error the result wraps that typed error; otherwise it is a
// plain error. A rules-changed failure first re-indexes account, so the
// client's next rule list and rebuild see the chain as it is.
func (s *TransactionService) simulationError(ctx context.Context, account, op, simError string) error {
	m := contractErrorPattern.FindStringSubmatch(simError)
	if m == nil {
		return fmt.Errorf("%s: %s", op, simError)
	}
	code, err := strconv.Atoi(m[1])
	if err != nil {
		return fmt.Errorf("%s: %s", op, simError)
	}
	metrics.ContextRuleContractErrorsTotal.WithLabelValues(strconv.Itoa(code)).Inc()
	kind := contractErrorKind(code)
	if kind == nil {
		return fmt.Errorf("%s: contract error #%d: %s", op, code, simError)
	}
	if errors.Is(kind, ErrRulesChanged) && account != "" && s.indexer != nil {
		if _, err := s.indexer.IndexAccount(ctx, account); err != nil {
			slog.Error("re-index after rules changed", "smartAccountAddress", account, "err", err)
		}
	}
	return fmt.Errorf("%s: %w", op, &ContractError{Code: code, Kind: kind})
}

// authEntriesAccount returns the first contract address among entries'
// credentials: the smart account a submitted transaction acts for.
func authEntriesAccount(entries []xdr.SorobanAuthorizationEntry) string {
	for _, e := range entries {
		if e.Credentials.Type != xdr.SorobanCredentialsTypeSorobanCredentialsAddress || e.Credentials.Address == nil {
			continue
		}
		if e.Credentials.Address.Address.Type != xdr.ScAddressTypeScAddressTypeContract {
			continue
		}
		if addr, err := e.Credentials.Address.Address.String(); err == nil {
			return addr
		}
	}
	return ""
}

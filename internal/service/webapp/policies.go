package webapp

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// PolicyKind names a policy contract. Requests name a kind; the address
// always comes from the PolicyRegistry, because a policy is code that
// decides authorization.
type PolicyKind string

const (
	PolicyThreshold         PolicyKind = "threshold"
	PolicyWeightedThreshold PolicyKind = "weighted_threshold"
	PolicySession           PolicyKind = "session"
	PolicySpendingLimit     PolicyKind = "spending_limit"
	PolicyUnknown           PolicyKind = "unknown"
)

// ErrPolicyNotAvailable is returned when a policy kind has no contract
// configured on this deployment. Features that need it answer 503.
var ErrPolicyNotAvailable = errors.New("policy is not configured on this deployment")

// ErrInvalidRuleParams wraps every guardrail failure in the rule and policy
// encoders and builders. Callers map it to a 400.
var ErrInvalidRuleParams = errors.New("invalid context rule parameters")

func invalidRuleParams(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidRuleParams, fmt.Sprintf(format, args...))
}

// PolicyRegistry maps this deployment's policy contracts to their kinds and
// back. It is built once at startup and never changes.
type PolicyRegistry struct {
	byKind    map[PolicyKind]string
	byAddress map[string]PolicyKind
}

// NewPolicyRegistry builds the registry from configured addresses. An empty
// address means the policy isn't deployed here and is skipped. Every other
// address must be a contract address, used by one kind only.
func NewPolicyRegistry(addresses map[PolicyKind]string) (*PolicyRegistry, error) {
	r := &PolicyRegistry{byKind: map[PolicyKind]string{}, byAddress: map[string]PolicyKind{}}
	for kind, addr := range addresses {
		switch kind {
		case PolicyThreshold, PolicyWeightedThreshold, PolicySession, PolicySpendingLimit:
		default:
			return nil, fmt.Errorf("unknown policy kind %q", kind)
		}
		if addr == "" {
			continue
		}
		if _, err := contractIDFromAddress(addr); err != nil {
			return nil, fmt.Errorf("%s policy address: %w", kind, err)
		}
		if other, dup := r.byAddress[addr]; dup {
			return nil, fmt.Errorf("policy address %s configured for both %s and %s", addr, other, kind)
		}
		r.byKind[kind] = addr
		r.byAddress[addr] = kind
	}
	return r, nil
}

// Address returns the contract for kind, or ErrPolicyNotAvailable.
func (r *PolicyRegistry) Address(kind PolicyKind) (string, error) {
	addr, ok := r.byKind[kind]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrPolicyNotAvailable, kind)
	}
	return addr, nil
}

// Kind classifies a policy address found on a rule. Anything not in the
// registry is PolicyUnknown and must never be trusted to authorize a call.
func (r *PolicyRegistry) Kind(address string) PolicyKind {
	if kind, ok := r.byAddress[address]; ok {
		return kind
	}
	return PolicyUnknown
}

// ── install-param encoders ──────────────────────────────────────────────────
//
// Each returns the policy's AccountParams struct as an ScMap. Soroban rejects
// an ScMap whose keys aren't sorted, so every map below lists its keys in
// sorted order.

const maxAllowedFns = 10 // session policy MAX_ALLOWED_FNS

// encodeThresholdParams encodes SimpleThresholdAccountParams { threshold }.
// The contract requires 1 ≤ threshold ≤ the rule's signer count.
func encodeThresholdParams(threshold uint32, signerCount int) (xdr.ScVal, error) {
	if threshold == 0 || int(threshold) > signerCount {
		return xdr.ScVal{}, invalidRuleParams("threshold %d must be between 1 and the rule's %d signers", threshold, signerCount)
	}
	return scMap(scMapEntry("threshold", scU32(threshold))), nil
}

// encodeSessionParams encodes SessionAccountParams { allowed_fns }: 1–10
// distinct, valid Soroban symbols.
func encodeSessionParams(fns []string) (xdr.ScVal, error) {
	if len(fns) == 0 || len(fns) > maxAllowedFns {
		return xdr.ScVal{}, invalidRuleParams("allowed_fns must list 1 to %d functions, got %d", maxAllowedFns, len(fns))
	}
	vals := make([]xdr.ScVal, 0, len(fns))
	seen := map[string]bool{}
	for _, fn := range fns {
		if !isValidSymbol(fn) {
			return xdr.ScVal{}, invalidRuleParams("allowed function %q is not a valid Soroban symbol", fn)
		}
		if seen[fn] {
			return xdr.ScVal{}, invalidRuleParams("allowed function %q is listed twice", fn)
		}
		seen[fn] = true
		vals = append(vals, scSymbol(fn))
	}
	return scMap(scMapEntry("allowed_fns", scVec(vals...))), nil
}

// encodeSpendingLimitParams encodes SpendingLimitAccountParams
// { period_ledgers, spending_limit }. limit is in the token's smallest unit.
func encodeSpendingLimitParams(limit *big.Int, periodLedgers uint32) (xdr.ScVal, error) {
	limitVal, err := positiveI128(limit)
	if err != nil {
		return xdr.ScVal{}, err
	}
	if periodLedgers == 0 {
		return xdr.ScVal{}, invalidRuleParams("period must be at least one ledger")
	}
	return scMap(
		scMapEntry("period_ledgers", scU32(periodLedgers)),
		scMapEntry("spending_limit", limitVal),
	), nil
}

// isValidSymbol reports whether s is a valid Soroban Symbol: 1–32 chars of
// [a-zA-Z0-9_].
func isValidSymbol(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for _, c := range []byte(s) {
		if !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

var maxI128 = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1))

// positiveI128 encodes v as an i128 ScVal, requiring 0 < v ≤ i128::MAX.
func positiveI128(v *big.Int) (xdr.ScVal, error) {
	if v == nil || v.Sign() <= 0 {
		return xdr.ScVal{}, invalidRuleParams("amount must be greater than zero")
	}
	if v.Cmp(maxI128) > 0 {
		return xdr.ScVal{}, invalidRuleParams("amount exceeds the i128 range")
	}
	lo := new(big.Int).And(v, new(big.Int).SetUint64(^uint64(0))).Uint64()
	hi := new(big.Int).Rsh(v, 64).Int64()
	return scI128(hi, lo), nil
}

// sortedPolicyMap builds add_context_rule's Map<Address, Val> argument with
// entries ordered by contract id, the order Soroban compares contract
// addresses in.
func sortedPolicyMap(policies map[string]xdr.ScVal) (xdr.ScVal, error) {
	type entry struct {
		id  xdr.ContractId
		key xdr.ScVal
		val xdr.ScVal
	}
	entries := make([]entry, 0, len(policies))
	for addr, param := range policies {
		id, err := contractIDFromAddress(addr)
		if err != nil {
			return xdr.ScVal{}, invalidRuleParams("policy %q is not a contract address", addr)
		}
		key, err := scAddress(addr)
		if err != nil {
			return xdr.ScVal{}, err
		}
		entries = append(entries, entry{id: id, key: key, val: param})
	}
	slices.SortFunc(entries, func(a, b entry) int { return slices.Compare(a.id[:], b.id[:]) })
	out := make([]xdr.ScMapEntry, len(entries))
	for i, e := range entries {
		out[i] = scMapEntryVal(e.key, e.val)
	}
	return scMap(out...), nil
}

// ── policy state reads ──────────────────────────────────────────────────────

// SpendingLimitData mirrors the spending-limit policy's stored state for one
// rule. Amounts are in the token's smallest unit.
type SpendingLimitData struct {
	SpendingLimit    *big.Int
	PeriodLedgers    uint32
	CachedTotalSpent *big.Int
	History          []SpendingEntry
}

// SpendingEntry is one recorded transfer.
type SpendingEntry struct {
	Amount         *big.Int
	LedgerSequence uint32
}

// SpentInWindow is what the policy will count against the limit at
// currentLedger. The stored total is only trimmed on the next transfer, so
// entries at or before currentLedger - period are dropped here the same way
// the contract drops them.
func (d SpendingLimitData) SpentInWindow(currentLedger uint32) *big.Int {
	cutoff := uint32(0)
	if currentLedger > d.PeriodLedgers {
		cutoff = currentLedger - d.PeriodLedgers
	}
	total := new(big.Int)
	for _, e := range d.History {
		if e.LedgerSequence > cutoff {
			total.Add(total, e.Amount)
		}
	}
	return total
}

// PolicyReader reads per-rule state from policy contracts.
type PolicyReader struct {
	soroban sorobanRPC
	rpcURL  string
}

func NewPolicyReader(soroban sorobanRPC, rpcURL string) *PolicyReader {
	return &PolicyReader{soroban: soroban, rpcURL: rpcURL}
}

func (p *PolicyReader) read(ctx context.Context, policy, fn string, ruleID uint32, account string) (xdr.ScVal, error) {
	accountVal, err := scAddress(account)
	if err != nil {
		return xdr.ScVal{}, fmt.Errorf("encode account: %w", err)
	}
	val, ok, err := simulateReadCall(ctx, p.soroban, p.rpcURL, policy, fn, scU32(ruleID), accountVal)
	if err != nil {
		return xdr.ScVal{}, fmt.Errorf("%s: %w", fn, err)
	}
	if !ok {
		return xdr.ScVal{}, fmt.Errorf("%s: policy not installed on rule %d", fn, ruleID)
	}
	return val, nil
}

// GetThreshold reads a threshold or weighted-threshold policy's threshold.
func (p *PolicyReader) GetThreshold(ctx context.Context, policy string, ruleID uint32, account string) (uint32, error) {
	val, err := p.read(ctx, policy, "get_threshold", ruleID, account)
	if err != nil {
		return 0, err
	}
	if val.Type != xdr.ScValTypeScvU32 || val.U32 == nil {
		return 0, fmt.Errorf("get_threshold: unexpected return type %s", val.Type)
	}
	return uint32(*val.U32), nil
}

// GetAllowedFns reads a session policy's allowlist.
func (p *PolicyReader) GetAllowedFns(ctx context.Context, policy string, ruleID uint32, account string) ([]string, error) {
	val, err := p.read(ctx, policy, "get_allowed_fns", ruleID, account)
	if err != nil {
		return nil, err
	}
	if val.Type != xdr.ScValTypeScvVec || val.Vec == nil || *val.Vec == nil {
		return nil, fmt.Errorf("get_allowed_fns: unexpected return type %s", val.Type)
	}
	fns := make([]string, 0, len(**val.Vec))
	for _, v := range **val.Vec {
		if v.Type != xdr.ScValTypeScvSymbol || v.Sym == nil {
			return nil, fmt.Errorf("get_allowed_fns: entry is %s, not a symbol", v.Type)
		}
		fns = append(fns, string(*v.Sym))
	}
	return fns, nil
}

// GetSpendingLimitData reads a spending-limit policy's state for a rule.
func (p *PolicyReader) GetSpendingLimitData(ctx context.Context, policy string, ruleID uint32, account string) (SpendingLimitData, error) {
	val, err := p.read(ctx, policy, "get_spending_limit_data", ruleID, account)
	if err != nil {
		return SpendingLimitData{}, err
	}
	return parseSpendingLimitData(val)
}

func parseSpendingLimitData(val xdr.ScVal) (SpendingLimitData, error) {
	limit, err := mapI128(val, "spending_limit")
	if err != nil {
		return SpendingLimitData{}, err
	}
	total, err := mapI128(val, "cached_total_spent")
	if err != nil {
		return SpendingLimitData{}, err
	}
	period, ok := scMapGet(val, "period_ledgers")
	if !ok || period.Type != xdr.ScValTypeScvU32 || period.U32 == nil {
		return SpendingLimitData{}, errors.New("spending limit data: missing period_ledgers")
	}
	data := SpendingLimitData{SpendingLimit: limit, PeriodLedgers: uint32(*period.U32), CachedTotalSpent: total}
	history, ok := scMapGet(val, "spending_history")
	if !ok || history.Type != xdr.ScValTypeScvVec || history.Vec == nil || *history.Vec == nil {
		return SpendingLimitData{}, errors.New("spending limit data: missing spending_history")
	}
	for _, e := range **history.Vec {
		amount, err := mapI128(e, "amount")
		if err != nil {
			return SpendingLimitData{}, err
		}
		seq, ok := scMapGet(e, "ledger_sequence")
		if !ok || seq.Type != xdr.ScValTypeScvU32 || seq.U32 == nil {
			return SpendingLimitData{}, errors.New("spending limit data: entry missing ledger_sequence")
		}
		data.History = append(data.History, SpendingEntry{Amount: amount, LedgerSequence: uint32(*seq.U32)})
	}
	return data, nil
}

func mapI128(m xdr.ScVal, key string) (*big.Int, error) {
	v, ok := scMapGet(m, key)
	if !ok || v.Type != xdr.ScValTypeScvI128 || v.I128 == nil {
		return nil, fmt.Errorf("spending limit data: missing i128 %s", key)
	}
	return i128ToBigInt(int64(v.I128.Hi), uint64(v.I128.Lo)), nil
}

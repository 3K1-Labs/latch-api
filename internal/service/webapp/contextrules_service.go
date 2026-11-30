package webapp

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// maxContextRuleScan bounds how many context-rule ids are probed when
// discovering or listing rules, so a malformed account can't cause
// unbounded RPC calls (mirrors the same bound in
// internal/service/webauthn_signin.go).
const maxContextRuleScan = 64

// expiryMarginLedgers is how close to its valid_until a rule may be and still
// be chosen to authorize a new transaction. It matches the 60-ledger
// validity of a built auth entry (setAddressCredentialExpiration), so a
// signed transaction can never land after the rule it names has expired.
const expiryMarginLedgers = 60

// ContextRuleDiscovery reports how a context rule was found for a target
// contract, matching lib/soroban-context-rules.ts's discovery result.
type ContextRuleDiscovery string

const (
	ContextRuleDiscoveryMatched  ContextRuleDiscovery = "matched"
	ContextRuleDiscoveryDefault  ContextRuleDiscovery = "default"
	ContextRuleDiscoveryFallback ContextRuleDiscovery = "fallback"
)

// ContextRuleSigner is one signer entry on a context rule.
type ContextRuleSigner struct {
	Kind            string // "External" | "Delegated" | "Other"
	VerifierAddress string // set for External
	GAddress        string // set for Delegated
	KeyDataHex      string // set for External
}

// ContextRuleSummary is a parsed on-chain context rule.
type ContextRuleSummary struct {
	ID                  uint32
	Name                string
	IsDefault           bool
	CallContractAddress string // "" if not a CallContract rule
	Signers             []ContextRuleSigner
	SignerIDs           []uint32 // global signer ids, aligned by position with Signers
	Policies            []string // policy contract C-addresses
	PolicyIDs           []uint32 // global policy ids, aligned by position with Policies
	ValidUntil          *uint32  // last valid ledger; nil = never expires
	// Raw is the ContextRule exactly as get_context_rule returned it. Policy
	// setters (set_threshold, set_spending_limit) take the whole struct.
	Raw xdr.ScVal
}

// IsExpired reports whether the rule is expired at currentLedger, using the
// contract's own check (valid_until < ledger sequence).
func (r ContextRuleSummary) IsExpired(currentLedger uint32) bool {
	return r.ValidUntil != nil && *r.ValidUntil < currentLedger
}

// SignerRef identifies one signer exactly, for choosing the rule it signs
// under. Build it with externalSignerRef or delegatedSignerRef.
type SignerRef struct {
	Kind            string // "External" | "Delegated"
	VerifierAddress string // External
	KeyDataHex      string // External
	GAddress        string // Delegated
}

func externalSignerRef(verifierAddress, keyDataHex string) SignerRef {
	return SignerRef{Kind: "External", VerifierAddress: verifierAddress, KeyDataHex: keyDataHex}
}

func delegatedSignerRef(gAddress string) SignerRef {
	return SignerRef{Kind: "Delegated", GAddress: gAddress}
}

// hasSigner reports whether the rule lists exactly this signer: same
// verifier and key for External, same G-address for Delegated.
func (r ContextRuleSummary) hasSigner(want SignerRef) bool {
	switch want.Kind {
	case "External":
		return ruleHasExactExternalSigner(r, want.VerifierAddress, want.KeyDataHex)
	case "Delegated":
		for _, sg := range r.Signers {
			if sg.Kind == "Delegated" && sg.GAddress == want.GAddress {
				return true
			}
		}
	}
	return false
}

var ErrNoContextRule = fmt.Errorf("no context rule found for this smart account")

// ErrSignerRuleNotFound is returned when a passkey's exact keyDataHex
// matches no context rule on the account at all — distinct from
// ErrNoContextRule (no rule of the needed type exists yet): this passkey
// simply isn't an authorized signer of this smart account, so no fallback
// rule should ever be used for it.
var ErrSignerRuleNotFound = errors.New("this passkey is not an authorized signer of this smart account")

type ContextRulesService struct {
	soroban sorobanRPC
	rpcURL  string
}

func NewContextRulesService(soroban sorobanRPC, rpcURL string) *ContextRulesService {
	return &ContextRulesService{soroban: soroban, rpcURL: rpcURL}
}

func (s *ContextRulesService) rulesCount(ctx context.Context, smartAccountAddress string) (uint32, error) {
	val, ok, err := simulateReadCall(ctx, s.soroban, s.rpcURL, smartAccountAddress, "get_context_rules_count")
	if err != nil {
		return 0, err
	}
	if !ok || val.Type != xdr.ScValTypeScvU32 || val.U32 == nil {
		return 0, nil
	}
	return uint32(*val.U32), nil
}

// getRule fetches and parses a single context rule. ok is false if the rule
// id doesn't exist (a gap in the id sequence), which callers scanning a
// range should skip rather than treat as fatal.
func (s *ContextRulesService) getRule(ctx context.Context, smartAccountAddress string, id uint32) (ContextRuleSummary, bool, error) {
	val, ok, err := simulateReadCall(ctx, s.soroban, s.rpcURL, smartAccountAddress, "get_context_rule", scU32(id))
	if err != nil {
		return ContextRuleSummary{}, false, err
	}
	if !ok {
		return ContextRuleSummary{}, false, nil
	}
	return parseContextRuleSummary(id, val), true, nil
}

// scanRules visits the account's live rules in id order until visit asks to
// stop. Rule ids are never reused and remove_context_rule decrements the
// live count, so after a removal live rules sit above id count-1: the scan
// keeps going until it has seen count live rules, bounded by
// maxContextRuleScan. Hitting that bound first means some rules were never
// seen: that is logged, and complete reports false, so a caller never
// treats a partial list as the whole account.
func (s *ContextRulesService) scanRules(ctx context.Context, smartAccountAddress string, visit func(ContextRuleSummary) (stop bool, err error)) (complete bool, err error) {
	count, err := s.rulesCount(ctx, smartAccountAddress)
	if err != nil {
		return false, err
	}

	var found uint32
	for id := uint32(0); id < maxContextRuleScan && found < count; id++ {
		rule, ok, err := s.getRule(ctx, smartAccountAddress, id)
		if err != nil {
			return false, err
		}
		if !ok {
			continue
		}
		found++
		stop, err := visit(rule)
		if err != nil || stop {
			return err == nil, err
		}
	}
	if found < count {
		slog.Warn("context rule scan reached its cap before finding every live rule",
			"smartAccountAddress", smartAccountAddress, "liveRules", count, "found", found, "scanCap", maxContextRuleScan)
		return false, nil
	}
	return true, nil
}

// selectable returns a check reporting whether a rule may be chosen to
// authorize a transaction built now: it must not expire within
// expiryMarginLedgers, the window in which a signed auth entry can still
// land. The latest ledger is fetched at most once, and only when a rule
// actually has an expiry.
func (s *ContextRulesService) selectable(ctx context.Context) func(ContextRuleSummary) (bool, error) {
	var current uint32
	fetched := false
	return func(rule ContextRuleSummary) (bool, error) {
		if rule.ValidUntil == nil {
			return true, nil
		}
		if !fetched {
			seq, err := s.soroban.GetLatestLedger(ctx, s.rpcURL)
			if err != nil {
				return false, fmt.Errorf("get latest ledger: %w", err)
			}
			if seq < 0 || seq > math.MaxUint32 {
				return false, fmt.Errorf("latest ledger %d out of range", seq)
			}
			current, fetched = uint32(seq), true
		}
		return !rule.IsExpired(current + expiryMarginLedgers), nil
	}
}

// DiscoverContextRule finds the context rule that authorizes calls to
// targetContractID, falling back to the account's Default rule, then to
// rule 0, mirroring lib/soroban-context-rules.ts's discoverContextRule().
// Rules that are expired, or about to be, are never chosen.
func (s *ContextRulesService) DiscoverContextRule(ctx context.Context, smartAccountAddress, targetContractID string) (uint32, ContextRuleDiscovery, error) {
	usable := s.selectable(ctx)
	var matchedID, defaultID uint32
	matched, haveDefault := false, false
	_, err := s.scanRules(ctx, smartAccountAddress, func(rule ContextRuleSummary) (bool, error) {
		if !rule.IsDefault && rule.CallContractAddress != targetContractID {
			return false, nil
		}
		ok, err := usable(rule)
		if err != nil || !ok {
			return false, err
		}
		if rule.CallContractAddress == targetContractID {
			matchedID, matched = rule.ID, true
			return true, nil
		}
		if !haveDefault {
			defaultID, haveDefault = rule.ID, true
		}
		return false, nil
	})
	if err != nil {
		return 0, "", err
	}

	switch {
	case matched:
		return matchedID, ContextRuleDiscoveryMatched, nil
	case haveDefault:
		return defaultID, ContextRuleDiscoveryDefault, nil
	default:
		return 0, ContextRuleDiscoveryFallback, nil
	}
}

// DiscoverDefaultContextRule finds the account's Default-variant context
// rule (used for setup transactions and swap paths, which always target
// the default rule rather than a per-contract one). Rules that are expired,
// or about to be, are never chosen.
func (s *ContextRulesService) DiscoverDefaultContextRule(ctx context.Context, smartAccountAddress string) (uint32, ContextRuleDiscovery, error) {
	usable := s.selectable(ctx)
	var id uint32
	found := false
	_, err := s.scanRules(ctx, smartAccountAddress, func(rule ContextRuleSummary) (bool, error) {
		if !rule.IsDefault {
			return false, nil
		}
		ok, err := usable(rule)
		if err != nil || !ok {
			return false, err
		}
		id, found = rule.ID, true
		return true, nil
	})
	if err != nil {
		return 0, "", err
	}
	if !found {
		return 0, ContextRuleDiscoveryFallback, nil
	}
	return id, ContextRuleDiscoveryDefault, nil
}

// RuleAtID fetches a single context rule by id. ok is false if no rule
// exists at that id. Ports lib/soroban-context-rules.ts's
// fetchContextRuleAtId()/getContextRule().
func (s *ContextRulesService) RuleAtID(ctx context.Context, smartAccountAddress string, id uint32) (ContextRuleSummary, bool, error) {
	return s.getRule(ctx, smartAccountAddress, id)
}

// FindRuleForSigner returns the rule signer should sign under for a call
// to targetContractID ("" when the call is not contract-specific, e.g. a
// swap or an arbitrary prepare-sign payload).
//
// Prefers a CallContract(targetContractID) rule that lists this exact
// signer; otherwise a Default rule that lists it. Rules that are expired, or
// about to be, are skipped. ok is false when no usable rule lists the signer
// at all — this never falls back to the first Default rule found, since a
// caller using this must be certain the returned rule actually authorizes
// the signer it's about to bind a signature to (see
// LATCH_BACKEND_BACKUP_SIGNER_SUBMIT.md).
func (s *ContextRulesService) FindRuleForSigner(ctx context.Context, smartAccountAddress string, signer SignerRef, targetContractID string) (id uint32, discovery ContextRuleDiscovery, ok bool, err error) {
	usable := s.selectable(ctx)
	var matchedID, defaultID uint32
	matched, haveDefault := false, false
	_, err = s.scanRules(ctx, smartAccountAddress, func(rule ContextRuleSummary) (bool, error) {
		isTarget := targetContractID != "" && rule.CallContractAddress == targetContractID
		if !isTarget && !rule.IsDefault {
			return false, nil
		}
		if !rule.hasSigner(signer) {
			return false, nil
		}
		live, err := usable(rule)
		if err != nil || !live {
			return false, err
		}
		if isTarget {
			matchedID, matched = rule.ID, true
			return true, nil
		}
		if !haveDefault {
			defaultID, haveDefault = rule.ID, true
		}
		return false, nil
	})
	if err != nil {
		return 0, "", false, err
	}

	switch {
	case matched:
		return matchedID, ContextRuleDiscoveryMatched, true, nil
	case haveDefault:
		return defaultID, ContextRuleDiscoveryDefault, true, nil
	default:
		return 0, "", false, nil
	}
}

// ListContextRules returns every context rule configured on the smart
// account, for GET /api/smart-account/context-rules. Expired rules are
// included: this is the account's full configuration, not a selection.
func (s *ContextRulesService) ListContextRules(ctx context.Context, smartAccountAddress string) ([]ContextRuleSummary, error) {
	rules, _, err := s.listAllContextRules(ctx, smartAccountAddress)
	return rules, err
}

// listAllContextRules is ListContextRules plus whether the scan saw every
// live rule (false when it hit maxContextRuleScan first).
func (s *ContextRulesService) listAllContextRules(ctx context.Context, smartAccountAddress string) ([]ContextRuleSummary, bool, error) {
	rules := []ContextRuleSummary{}
	complete, err := s.scanRules(ctx, smartAccountAddress, func(rule ContextRuleSummary) (bool, error) {
		rules = append(rules, rule)
		return false, nil
	})
	if err != nil {
		return nil, false, err
	}
	return rules, complete, nil
}

// ruleHasExternalSigner reports whether rule has any External (passkey/
// ed25519) signer. Ports lib/soroban-context-rules.ts's ruleHasExternalSigner().
func ruleHasExternalSigner(rule ContextRuleSummary) bool {
	for _, sg := range rule.Signers {
		if sg.Kind == "External" {
			return true
		}
	}
	return false
}

// delegatedGFromContextRule returns rule's sole Delegated G-address signer,
// or "" if rule doesn't authorize exactly one Delegated signer and nothing
// else (i.e. it isn't a bundler-only-delegated admin rule). Ports
// lib/bundler-config.ts's delegatedGFromContextRule().
func delegatedGFromContextRule(rule ContextRuleSummary) string {
	var delegatedG string
	count := 0
	for _, sg := range rule.Signers {
		if sg.Kind == "External" {
			return ""
		}
		if sg.Kind == "Delegated" {
			count++
			delegatedG = sg.GAddress
		}
	}
	if count != 1 {
		return ""
	}
	return delegatedG
}

// ── on-chain rule/signer parsing ─────────────────────────────────────────────

func parseContextRuleSummary(id uint32, rule xdr.ScVal) ContextRuleSummary {
	summary := ContextRuleSummary{ID: id, Raw: rule}

	if contextType, ok := scMapGet(rule, "context_type"); ok {
		summary.IsDefault = ruleContextTypeIsDefault(contextType)
		if addr, ok := ruleContextTypeCallContractAddress(contextType); ok {
			summary.CallContractAddress = addr
		}
	}
	if nameVal, ok := scMapGet(rule, "name"); ok && nameVal.Type == xdr.ScValTypeScvString && nameVal.Str != nil {
		summary.Name = string(*nameVal.Str)
	}
	if signersVal, ok := scMapGet(rule, "signers"); ok && signersVal.Type == xdr.ScValTypeScvVec && signersVal.Vec != nil && *signersVal.Vec != nil {
		for _, s := range **signersVal.Vec {
			summary.Signers = append(summary.Signers, parseContextRuleSigner(s))
		}
	}
	summary.SignerIDs = parseU32Vec(rule, "signer_ids")
	summary.PolicyIDs = parseU32Vec(rule, "policy_ids")
	if policiesVal, ok := scMapGet(rule, "policies"); ok && policiesVal.Type == xdr.ScValTypeScvVec && policiesVal.Vec != nil && *policiesVal.Vec != nil {
		for _, p := range **policiesVal.Vec {
			// An undecodable entry is kept as "" so Policies stays aligned
			// with PolicyIDs.
			addr, _ := scValToAddressString(p)
			summary.Policies = append(summary.Policies, addr)
		}
	}
	// valid_until is Option<u32>: Void for None, U32 for Some.
	if v, ok := scMapGet(rule, "valid_until"); ok && v.Type == xdr.ScValTypeScvU32 && v.U32 != nil {
		ledger := uint32(*v.U32)
		summary.ValidUntil = &ledger
	}

	return summary
}

// parseU32Vec decodes the Vec<u32> stored under key in a rule map; entries
// that aren't u32 are skipped.
func parseU32Vec(rule xdr.ScVal, key string) []uint32 {
	v, ok := scMapGet(rule, key)
	if !ok || v.Type != xdr.ScValTypeScvVec || v.Vec == nil || *v.Vec == nil {
		return nil
	}
	var out []uint32
	for _, e := range **v.Vec {
		if e.Type == xdr.ScValTypeScvU32 && e.U32 != nil {
			out = append(out, uint32(*e.U32))
		}
	}
	return out
}

// ruleContextTypeIsDefault reports whether a context_type ScVal is the unit
// "Default" enum variant, encoded either as a bare Symbol or as a
// single-element Vec[Symbol].
func ruleContextTypeIsDefault(contextType xdr.ScVal) bool {
	if contextType.Type == xdr.ScValTypeScvSymbol && contextType.Sym != nil {
		return string(*contextType.Sym) == "Default"
	}
	if contextType.Type == xdr.ScValTypeScvVec && contextType.Vec != nil && *contextType.Vec != nil {
		vec := **contextType.Vec
		if len(vec) >= 1 && vec[0].Type == xdr.ScValTypeScvSymbol && vec[0].Sym != nil {
			return string(*vec[0].Sym) == "Default"
		}
	}
	return false
}

// ruleContextTypeCallContractAddress extracts the target contract address
// from a context_type ScVal representing the "CallContract(address)" tuple
// enum variant: Vec[Symbol("CallContract"), Address].
func ruleContextTypeCallContractAddress(contextType xdr.ScVal) (string, bool) {
	if contextType.Type != xdr.ScValTypeScvVec || contextType.Vec == nil || *contextType.Vec == nil {
		return "", false
	}
	vec := **contextType.Vec
	if len(vec) < 2 || vec[0].Type != xdr.ScValTypeScvSymbol || vec[0].Sym == nil || string(*vec[0].Sym) != "CallContract" {
		return "", false
	}
	addr, err := scValToAddressString(vec[1])
	if err != nil {
		return "", false
	}
	return addr, true
}

// parseContextRuleSigner decodes one signer tuple: Vec[Symbol("External"),
// Address(verifier), Bytes(keyData)] or Vec[Symbol("Delegated"), Address(g)].
func parseContextRuleSigner(v xdr.ScVal) ContextRuleSigner {
	if v.Type != xdr.ScValTypeScvVec || v.Vec == nil || *v.Vec == nil {
		return ContextRuleSigner{Kind: "Other"}
	}
	tuple := **v.Vec
	if len(tuple) == 0 || tuple[0].Type != xdr.ScValTypeScvSymbol || tuple[0].Sym == nil {
		return ContextRuleSigner{Kind: "Other"}
	}

	switch string(*tuple[0].Sym) {
	case "External":
		if len(tuple) < 3 {
			return ContextRuleSigner{Kind: "Other"}
		}
		verifier, _ := scValToAddressString(tuple[1])
		var keyDataHex string
		if tuple[2].Type == xdr.ScValTypeScvBytes && tuple[2].Bytes != nil {
			keyDataHex = hex.EncodeToString(*tuple[2].Bytes)
		}
		return ContextRuleSigner{Kind: "External", VerifierAddress: verifier, KeyDataHex: keyDataHex}
	case "Delegated":
		if len(tuple) < 2 {
			return ContextRuleSigner{Kind: "Other"}
		}
		g, _ := scValToAddressString(tuple[1])
		return ContextRuleSigner{Kind: "Delegated", GAddress: g}
	default:
		return ContextRuleSigner{Kind: "Other"}
	}
}

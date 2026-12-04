package webapp

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"slices"
	"time"

	"github.com/google/uuid"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/latch/backend/internal/service"
	"github.com/redis/go-redis/v9"
	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// Errors the rule admin builds and confirm return; handlers map each to a
// code (docs: context-rules guide §13).
var (
	// ErrNoUsableAdminRule: no live, policy-free Default rule lists the
	// caller's signer alone, so the caller can't authorize an admin change.
	ErrNoUsableAdminRule = errors.New("no usable admin rule lists this signer")
	// ErrContextRuleNotFound: the rule id isn't live on the account.
	ErrContextRuleNotFound = errors.New("context rule not found")
	// ErrRuleNotManageable: the rule exists but isn't the kind this
	// endpoint changes (e.g. revoking the admin rule through the session
	// route).
	ErrRuleNotManageable = errors.New("this rule can't be changed through this endpoint")
	// ErrTargetNotAllowed: the contract a new rule would scope to is the
	// account itself, a policy, verifier, factory or the FeeForwarder, or
	// isn't on the session allowlist (G4, G5).
	ErrTargetNotAllowed = errors.New("target contract is not allowed")
	// ErrRuleExpiryInvalid: the requested lifetime is outside the
	// configured bounds (G14).
	ErrRuleExpiryInvalid = errors.New("rule lifetime is outside the allowed range")
	// ErrRuleExists: a rule for the same key and scope already exists with
	// different settings; change or revoke it instead of adding another.
	ErrRuleExists = errors.New("a rule for this key and contract already exists with different settings")
	// ErrRuleIndexFailed: the change landed on chain but recording it
	// failed. Confirm is safe to retry.
	ErrRuleIndexFailed = errors.New("rule change landed on chain but indexing it failed")
	// ErrUnknownAccount: latch-api doesn't serve this smart account, so its
	// rules are neither read nor indexed.
	ErrUnknownAccount = errors.New("latch-api does not serve this smart account")
	// ErrNotAccountOwner: the authenticated caller doesn't own the account.
	ErrNotAccountOwner = errors.New("this smart account does not belong to the caller")
)

// RequireKnownAccount returns ErrUnknownAccount unless latch-api serves
// account (it was deployed, registered or indexed here).
func (s *RuleAdminService) RequireKnownAccount(ctx context.Context, account string) error {
	known, err := s.q.IsKnownSmartAccount(ctx, account)
	if err != nil {
		return fmt.Errorf("check known account: %w", err)
	}
	if !known.Valid || !known.Bool {
		return ErrUnknownAccount
	}
	return nil
}

// RequireOwner returns ErrNotAccountOwner unless the mobile caller owns
// account: a wallet-scoped token is the wallet itself, and a user token must
// be the user the account is registered to.
func (s *RuleAdminService) RequireOwner(ctx context.Context, userID, scope, account string) error {
	if scope == service.ScopeWallet {
		if userID != account {
			return ErrNotAccountOwner
		}
		return nil
	}
	uid, err := uuid.Parse(userID)
	if err != nil {
		return ErrNotAccountOwner
	}
	owner, err := s.q.GetSmartAccountRegistrationUserID(ctx, account)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotAccountOwner
	}
	if err != nil {
		return fmt.Errorf("get smart account registration: %w", err)
	}
	if owner != uid {
		return ErrNotAccountOwner
	}
	return nil
}

// ledgerCloseSeconds is the network's target ledger close time, used to turn
// a requested duration into a ledger count and back. Real close times vary,
// so every time derived from it is an estimate.
const ledgerCloseSeconds = 5

// Spending-limit periods a client may ask for, in ledgers.
var allowancePeriodLedgers = map[string]uint32{
	"day":   86400 / ledgerCloseSeconds,
	"week":  7 * 86400 / ledgerCloseSeconds,
	"month": 30 * 86400 / ledgerCloseSeconds,
}

// Names given to rules this service creates (≤ 20 bytes).
const (
	sessionRuleName   = "session"
	allowanceRuleName = "allowance"
)

// RuleAdminConfig bounds what the rule admin builds will create.
type RuleAdminConfig struct {
	// SessionTargets is the dApp allowlist for sessions. Empty allows any
	// contract that passes the protected-contract checks.
	SessionTargets []string
	// MinRuleDuration and MaxRuleDuration bound a session's or allowance's
	// lifetime (G7, G14).
	MinRuleDuration time.Duration
	MaxRuleDuration time.Duration
	// ProtectedContracts may never be a new rule's target: the factory and
	// the verifiers (policies and the FeeForwarder are added at check time).
	ProtectedContracts []string
}

// RuleAdminService builds the owner's changes to session and allowance rules
// (context-rules guide Phase 4–5): the owner signs with their admin rule and
// submits through the existing submit routes; Confirm then re-reads the
// account from chain into the rule index.
type RuleAdminService struct {
	tx       *TransactionService
	rules    *ContextRulesService
	registry *PolicyRegistry
	policies *PolicyReader
	indexer  accountIndexer
	q        *db.Queries
	cfg      RuleAdminConfig
	intents  ruleIntentStore
}

// intents (Redis) blocks a duplicate session or allowance build while the
// first may still be landing; nil turns that off.
func NewRuleAdminService(tx *TransactionService, rules *ContextRulesService, registry *PolicyRegistry, policies *PolicyReader, indexer accountIndexer, q *db.Queries, cfg RuleAdminConfig, intents *redis.Client) *RuleAdminService {
	s := &RuleAdminService{tx: tx, rules: rules, registry: registry, policies: policies, indexer: indexer, q: q, cfg: cfg}
	if intents != nil {
		s.intents = intents
	}
	return s
}

// AdminSigner is the owner key authorizing a change: a passkey
// (KeyDataHex), a seed wallet's ed25519 key (PublicKeyHex) or a delegated
// G-address.
type AdminSigner struct {
	Type         string // "passkey" | "ed25519" | "delegated"
	KeyDataHex   string
	PublicKeyHex string
	GAddress     string
}

func (s *RuleAdminService) signerRef(a AdminSigner) (SignerRef, error) {
	switch a.Type {
	case "passkey":
		if a.KeyDataHex == "" {
			return SignerRef{}, invalidRuleParams("key data is required for a passkey signer")
		}
		return externalSignerRef(s.tx.webauthnVerifierAddress, a.KeyDataHex), nil
	case "ed25519":
		if a.PublicKeyHex == "" {
			return SignerRef{}, invalidRuleParams("public key is required for an ed25519 signer")
		}
		return externalSignerRef(s.tx.ed25519VerifierAddress, a.PublicKeyHex), nil
	case "delegated":
		if !isValidGAddress(a.GAddress) {
			return SignerRef{}, invalidRuleParams("a valid G-address is required for a delegated signer")
		}
		return delegatedSignerRef(a.GAddress), nil
	default:
		return SignerRef{}, invalidRuleParams("signer type must be passkey, ed25519 or delegated")
	}
}

// RuleBuildResult is a built admin transaction for the owner to sign, or,
// when AlreadyConfigured, the rule that already does what was asked.
type RuleBuildResult struct {
	BuildAuthTransactionResult
	AlreadyConfigured bool
	// RuleID is the rule being changed, or the existing rule when
	// AlreadyConfigured. A new rule's id is only known at confirm.
	RuleID uint32
	// RuleValidUntil is the expiry ledger the build sets, if any.
	RuleValidUntil *uint32
	// ExpiryDiffers: AlreadyConfigured, but the existing rule expires more
	// than an hour from the requested lifetime. The client can offer extend.
	ExpiryDiffers bool
}

// adminState is what every build reads first: the account's rules, the
// current ledger, and the admin rule that will authorize the change.
type adminState struct {
	rules   []ContextRuleSummary
	ledger  uint32
	admin   ContextRuleSummary
	signer  AdminSigner
	account string
}

func (s *RuleAdminService) loadAdmin(ctx context.Context, account string, signer AdminSigner) (adminState, error) {
	ref, err := s.signerRef(signer)
	if err != nil {
		return adminState{}, err
	}
	rules, _, err := s.rules.listAllContextRules(ctx, account)
	if err != nil {
		return adminState{}, fmt.Errorf("list context rules: %w", err)
	}
	ledger, err := s.currentLedger(ctx)
	if err != nil {
		return adminState{}, err
	}
	// G16/G17/G18: a live Default rule with no policies needs all of its
	// signers, so only a rule whose sole signer is the caller can be
	// satisfied by the caller alone.
	for _, rule := range rules {
		if rule.IsDefault && len(rule.Policies) == 0 && len(rule.Signers) == 1 &&
			rule.hasSigner(ref) && !rule.IsExpired(ledger+expiryMarginLedgers) {
			return adminState{rules: rules, ledger: ledger, admin: rule, signer: signer, account: account}, nil
		}
	}
	return adminState{}, ErrNoUsableAdminRule
}

func (s *RuleAdminService) currentLedger(ctx context.Context) (uint32, error) {
	latest, err := s.tx.soroban.GetLatestLedger(ctx, s.tx.rpcURL)
	if err != nil {
		return 0, fmt.Errorf("get latest ledger: %w", err)
	}
	if latest < 0 || latest > math.MaxUint32 {
		return 0, fmt.Errorf("latest ledger %d out of range", latest)
	}
	return uint32(latest), nil
}

// build simulates fn authorized by the admin rule, for the owner to sign.
func (s *RuleAdminService) build(ctx context.Context, st adminState, fn xdr.HostFunction) (BuildAuthTransactionResult, error) {
	bundlerMode, delegatedG := adminBundlerDelegatedAuth(st.admin, true)
	return s.tx.buildSetupAuthTransaction(ctx, fn, authTransactionCoreInput{
		smartAccountAddress:      st.account,
		contextRuleID:            st.admin.ID,
		signerType:               st.signer.Type,
		signerG:                  st.signer.GAddress,
		feePayerG:                s.tx.bundler.PublicKey(),
		bundlerDelegatedAuthMode: bundlerMode,
		delegatedAuthG:           delegatedG,
	})
}

// validUntilFor turns a lifetime into an expiry ledger, within bounds.
func (s *RuleAdminService) validUntilFor(ledger uint32, d time.Duration) (uint32, error) {
	if d < s.cfg.MinRuleDuration || d > s.cfg.MaxRuleDuration {
		return 0, fmt.Errorf("%w: lifetime must be between %s and %s", ErrRuleExpiryInvalid, s.cfg.MinRuleDuration, s.cfg.MaxRuleDuration)
	}
	ledgers := uint64(d / (ledgerCloseSeconds * time.Second))
	if uint64(ledger)+ledgers > math.MaxUint32 {
		return 0, fmt.Errorf("%w: lifetime too long", ErrRuleExpiryInvalid)
	}
	return ledger + uint32(ledgers), nil
}

// checkTarget enforces G4/G5 for a new rule's CallContract target, and the
// session allowlist when sessionAllowlist is set.
func (s *RuleAdminService) checkTarget(ctx context.Context, account, target string, sessionAllowlist bool) error {
	if _, err := contractIDFromAddress(target); err != nil {
		return invalidRuleParams("target %q is not a contract address", target)
	}
	if target == account {
		return fmt.Errorf("%w: a rule may not target the account itself", ErrTargetNotAllowed)
	}
	if slices.Contains(s.cfg.ProtectedContracts, target) || s.registry.Kind(target) != PolicyUnknown {
		return fmt.Errorf("%w: %s is a Latch system contract", ErrTargetNotAllowed, target)
	}
	if s.tx.gasless != nil {
		cfg, err := s.tx.gasless.FeeTokens(ctx)
		if err != nil {
			return fmt.Errorf("read fee forwarder address: %w", err)
		}
		if cfg.FeeForwarder != "" && cfg.FeeForwarder == target {
			return fmt.Errorf("%w: %s is the FeeForwarder", ErrTargetNotAllowed, target)
		}
	}
	if sessionAllowlist && len(s.cfg.SessionTargets) > 0 && !slices.Contains(s.cfg.SessionTargets, target) {
		return fmt.Errorf("%w: %s is not on the session allowlist", ErrTargetNotAllowed, target)
	}
	return nil
}

// keySigner is the External(ed25519 verifier, key) signer for a session or
// allowance key the backend never holds the secret of.
func (s *RuleAdminService) keySigner(pubKeyHex string) (xdr.ScVal, SignerRef, error) {
	if s.tx.ed25519VerifierAddress == "" {
		return xdr.ScVal{}, SignerRef{}, fmt.Errorf("%w: ed25519 verifier not configured", ErrPolicyNotAvailable)
	}
	if !isValidEd25519PublicKeyHex(pubKeyHex) {
		return xdr.ScVal{}, SignerRef{}, invalidRuleParams("public key must be 32 bytes of hex")
	}
	raw, err := hex.DecodeString(normalizeHex(pubKeyHex))
	if err != nil {
		return xdr.ScVal{}, SignerRef{}, invalidRuleParams("public key must be hex")
	}
	val, err := buildExternalSignerScVal(s.tx.ed25519VerifierAddress, raw)
	if err != nil {
		return xdr.ScVal{}, SignerRef{}, err
	}
	return val, externalSignerRef(s.tx.ed25519VerifierAddress, normalizeHex(pubKeyHex)), nil
}

// liveRule returns rule id if it is live on the account.
func liveRule(rules []ContextRuleSummary, id uint32) (ContextRuleSummary, bool) {
	for _, r := range rules {
		if r.ID == id {
			return r, true
		}
	}
	return ContextRuleSummary{}, false
}

func (s *RuleAdminService) ruleHasKind(rule ContextRuleSummary, kind PolicyKind) bool {
	return slices.ContainsFunc(rule.Policies, func(p string) bool { return s.registry.Kind(p) == kind })
}

// ── sessions ────────────────────────────────────────────────────────────────

// CreateSessionInput asks for a session key that may call AllowedFns on
// TargetContract until Duration from now.
type CreateSessionInput struct {
	SmartAccountAddress string
	Signer              AdminSigner
	TargetContract      string
	SessionPublicKeyHex string
	AllowedFns          []string
	Duration            time.Duration
}

// CreateSession builds add_context_rule(CallContract(target), "session",
// expiry, [External(ed25519, sessionKey)], {session policy: allowed fns}).
func (s *RuleAdminService) CreateSession(ctx context.Context, in CreateSessionInput) (RuleBuildResult, error) {
	policy, err := s.registry.Address(PolicySession)
	if err != nil {
		return RuleBuildResult{}, err
	}
	params, err := encodeSessionParams(in.AllowedFns)
	if err != nil {
		return RuleBuildResult{}, err
	}
	signerVal, signerRef, err := s.keySigner(in.SessionPublicKeyHex)
	if err != nil {
		return RuleBuildResult{}, err
	}
	if err := s.checkTarget(ctx, in.SmartAccountAddress, in.TargetContract, true); err != nil {
		return RuleBuildResult{}, err
	}
	st, err := s.loadAdmin(ctx, in.SmartAccountAddress, in.Signer)
	if err != nil {
		return RuleBuildResult{}, err
	}

	for _, rule := range st.rules {
		if rule.CallContractAddress != in.TargetContract || !rule.hasSigner(signerRef) || !s.ruleHasKind(rule, PolicySession) || rule.IsExpired(st.ledger) {
			continue
		}
		fns, err := s.policies.GetAllowedFns(ctx, policy, rule.ID, in.SmartAccountAddress)
		if err != nil {
			return RuleBuildResult{}, fmt.Errorf("read session %d: %w", rule.ID, err)
		}
		if sameSet(fns, in.AllowedFns) {
			return RuleBuildResult{AlreadyConfigured: true, RuleID: rule.ID, RuleValidUntil: rule.ValidUntil,
				ExpiryDiffers: s.expiryDiffers(st.ledger, in.Duration, rule.ValidUntil)}, nil
		}
		return RuleBuildResult{}, fmt.Errorf("%w: rule %d", ErrRuleExists, rule.ID)
	}

	validUntil, err := s.validUntilFor(st.ledger, in.Duration)
	if err != nil {
		return RuleBuildResult{}, err
	}
	contextType, err := buildCallContractContextType(in.TargetContract)
	if err != nil {
		return RuleBuildResult{}, err
	}
	fn, err := buildAddContextRule(in.SmartAccountAddress, NewContextRule{
		ContextType: contextType,
		Name:        sessionRuleName,
		ValidUntil:  &validUntil,
		Signers:     []xdr.ScVal{signerVal},
		Policies:    map[string]xdr.ScVal{policy: params},
	})
	if err != nil {
		return RuleBuildResult{}, err
	}
	built, err := s.build(ctx, st, fn)
	if err != nil {
		return RuleBuildResult{}, err
	}
	key := ruleIntentKey(in.SmartAccountAddress, RulePurposeSession, in.TargetContract, in.SessionPublicKeyHex)
	if err := s.claimIntent(ctx, key, built.AuthDigestHex); err != nil {
		return RuleBuildResult{}, err
	}
	return RuleBuildResult{BuildAuthTransactionResult: built, RuleValidUntil: &validUntil}, nil
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// ── allowances ──────────────────────────────────────────────────────────────

// CreateAllowanceInput asks for a spender key that may transfer up to Limit
// of an asset per Period until Duration from now.
type CreateAllowanceInput struct {
	SmartAccountAddress string
	Signer              AdminSigner
	AssetID             string
	SpenderPublicKeyHex string
	Limit               string // decimal, in the asset's display units
	Period              string // "day" | "week" | "month"
	Duration            time.Duration
}

// allowanceLimit parses a display-unit limit into the token's smallest unit.
func allowanceLimit(limit string, decimals int) (*big.Int, error) {
	hi, lo, err := parseAmountToI128(limit, decimals)
	if err != nil {
		return nil, invalidRuleParams("limit: %v", err)
	}
	v := i128ToBigInt(hi, lo)
	if v.Sign() <= 0 {
		return nil, invalidRuleParams("limit must be greater than zero")
	}
	return v, nil
}

// CreateAllowance builds add_context_rule(CallContract(token), "allowance",
// expiry, [External(ed25519, spender)], {spending-limit policy: limit,
// period}). The asset comes from the catalog, never a raw token address.
func (s *RuleAdminService) CreateAllowance(ctx context.Context, in CreateAllowanceInput, catalog []CatalogAsset) (RuleBuildResult, error) {
	policy, err := s.registry.Address(PolicySpendingLimit)
	if err != nil {
		return RuleBuildResult{}, err
	}
	asset, err := ResolveAsset(catalog, in.AssetID, "")
	if err != nil {
		return RuleBuildResult{}, invalidRuleParams("unknown asset %q", in.AssetID)
	}
	period, ok := allowancePeriodLedgers[in.Period]
	if !ok {
		return RuleBuildResult{}, invalidRuleParams("period must be day, week or month")
	}
	limit, err := allowanceLimit(in.Limit, asset.Decimals)
	if err != nil {
		return RuleBuildResult{}, err
	}
	params, err := encodeSpendingLimitParams(limit, period)
	if err != nil {
		return RuleBuildResult{}, err
	}
	signerVal, signerRef, err := s.keySigner(in.SpenderPublicKeyHex)
	if err != nil {
		return RuleBuildResult{}, err
	}
	if err := s.checkTarget(ctx, in.SmartAccountAddress, asset.ContractID, false); err != nil {
		return RuleBuildResult{}, err
	}
	st, err := s.loadAdmin(ctx, in.SmartAccountAddress, in.Signer)
	if err != nil {
		return RuleBuildResult{}, err
	}

	for _, rule := range st.rules {
		if rule.CallContractAddress != asset.ContractID || !rule.hasSigner(signerRef) || !s.ruleHasKind(rule, PolicySpendingLimit) || rule.IsExpired(st.ledger) {
			continue
		}
		data, err := s.policies.GetSpendingLimitData(ctx, policy, rule.ID, in.SmartAccountAddress)
		if err != nil {
			return RuleBuildResult{}, fmt.Errorf("read allowance %d: %w", rule.ID, err)
		}
		if data.SpendingLimit.Cmp(limit) == 0 && data.PeriodLedgers == period {
			return RuleBuildResult{AlreadyConfigured: true, RuleID: rule.ID, RuleValidUntil: rule.ValidUntil,
				ExpiryDiffers: s.expiryDiffers(st.ledger, in.Duration, rule.ValidUntil)}, nil
		}
		return RuleBuildResult{}, fmt.Errorf("%w: rule %d", ErrRuleExists, rule.ID)
	}

	validUntil, err := s.validUntilFor(st.ledger, in.Duration)
	if err != nil {
		return RuleBuildResult{}, err
	}
	contextType, err := buildCallContractContextType(asset.ContractID)
	if err != nil {
		return RuleBuildResult{}, err
	}
	fn, err := buildAddContextRule(in.SmartAccountAddress, NewContextRule{
		ContextType: contextType,
		Name:        allowanceRuleName,
		ValidUntil:  &validUntil,
		Signers:     []xdr.ScVal{signerVal},
		Policies:    map[string]xdr.ScVal{policy: params},
	})
	if err != nil {
		return RuleBuildResult{}, err
	}
	built, err := s.build(ctx, st, fn)
	if err != nil {
		return RuleBuildResult{}, err
	}
	key := ruleIntentKey(in.SmartAccountAddress, RulePurposeAllowance, asset.ContractID, in.SpenderPublicKeyHex)
	if err := s.claimIntent(ctx, key, built.AuthDigestHex); err != nil {
		return RuleBuildResult{}, err
	}
	return RuleBuildResult{BuildAuthTransactionResult: built, RuleValidUntil: &validUntil}, nil
}

// UpdateAllowanceInput changes an allowance's per-period limit.
type UpdateAllowanceInput struct {
	SmartAccountAddress string
	Signer              AdminSigner
	RuleID              uint32
	Limit               string
}

// UpdateAllowanceLimit builds set_spending_limit on the spending-limit
// policy for an existing allowance rule.
func (s *RuleAdminService) UpdateAllowanceLimit(ctx context.Context, in UpdateAllowanceInput, catalog []CatalogAsset) (RuleBuildResult, error) {
	policy, err := s.registry.Address(PolicySpendingLimit)
	if err != nil {
		return RuleBuildResult{}, err
	}
	st, err := s.loadAdmin(ctx, in.SmartAccountAddress, in.Signer)
	if err != nil {
		return RuleBuildResult{}, err
	}
	rule, err := s.managedRule(st, in.RuleID, RuleKindAllowance)
	if err != nil {
		return RuleBuildResult{}, err
	}
	asset, err := ResolveAsset(catalog, "", rule.CallContractAddress)
	if err != nil {
		return RuleBuildResult{}, fmt.Errorf("%w: allowance token is not in the asset catalog", ErrRuleNotManageable)
	}
	limit, err := allowanceLimit(in.Limit, asset.Decimals)
	if err != nil {
		return RuleBuildResult{}, err
	}
	data, err := s.policies.GetSpendingLimitData(ctx, policy, rule.ID, in.SmartAccountAddress)
	if err != nil {
		return RuleBuildResult{}, fmt.Errorf("read allowance %d: %w", rule.ID, err)
	}
	if data.SpendingLimit.Cmp(limit) == 0 {
		return RuleBuildResult{AlreadyConfigured: true, RuleID: rule.ID, RuleValidUntil: rule.ValidUntil}, nil
	}
	fn, err := buildSetSpendingLimit(policy, limit, rule, in.SmartAccountAddress)
	if err != nil {
		return RuleBuildResult{}, err
	}
	built, err := s.build(ctx, st, fn)
	if err != nil {
		return RuleBuildResult{}, err
	}
	return RuleBuildResult{BuildAuthTransactionResult: built, RuleID: rule.ID, RuleValidUntil: rule.ValidUntil}, nil
}

// ── revoke / extend ─────────────────────────────────────────────────────────

// RuleKind names the rules the revoke and extend routes may change.
type RuleKind string

const (
	RuleKindSession   RuleKind = "session"
	RuleKindAllowance RuleKind = "allowance"
)

// managedRule returns a live rule of kind: a CallContract rule carrying
// that kind's policy. Anything else (the admin rule, a backup, a send rule)
// is refused, so these routes can't strip the owner's access (G2).
func (s *RuleAdminService) managedRule(st adminState, id uint32, kind RuleKind) (ContextRuleSummary, error) {
	rule, ok := liveRule(st.rules, id)
	if !ok {
		return ContextRuleSummary{}, ErrContextRuleNotFound
	}
	policy := PolicySession
	if kind == RuleKindAllowance {
		policy = PolicySpendingLimit
	}
	if rule.CallContractAddress == "" || !s.ruleHasKind(rule, policy) || rule.ID == st.admin.ID {
		return ContextRuleSummary{}, fmt.Errorf("%w: rule %d is not a %s", ErrRuleNotManageable, id, kind)
	}
	return rule, nil
}

// RuleChangeInput names a session or allowance rule to revoke or extend.
type RuleChangeInput struct {
	SmartAccountAddress string
	Signer              AdminSigner
	RuleID              uint32
	Kind                RuleKind
	Duration            time.Duration // extend only: new lifetime from now
}

// RevokeRule builds remove_context_rule for a session or allowance.
func (s *RuleAdminService) RevokeRule(ctx context.Context, in RuleChangeInput) (RuleBuildResult, error) {
	st, err := s.loadAdmin(ctx, in.SmartAccountAddress, in.Signer)
	if err != nil {
		return RuleBuildResult{}, err
	}
	rule, err := s.managedRule(st, in.RuleID, in.Kind)
	if err != nil {
		return RuleBuildResult{}, err
	}
	fn, err := buildRemoveContextRule(in.SmartAccountAddress, rule.ID)
	if err != nil {
		return RuleBuildResult{}, err
	}
	built, err := s.build(ctx, st, fn)
	if err != nil {
		return RuleBuildResult{}, err
	}
	return RuleBuildResult{BuildAuthTransactionResult: built, RuleID: rule.ID}, nil
}

// ExtendRule builds update_context_rule_valid_until, setting a session's or
// allowance's expiry to Duration from now (which may also shorten it).
func (s *RuleAdminService) ExtendRule(ctx context.Context, in RuleChangeInput) (RuleBuildResult, error) {
	st, err := s.loadAdmin(ctx, in.SmartAccountAddress, in.Signer)
	if err != nil {
		return RuleBuildResult{}, err
	}
	rule, err := s.managedRule(st, in.RuleID, in.Kind)
	if err != nil {
		return RuleBuildResult{}, err
	}
	validUntil, err := s.validUntilFor(st.ledger, in.Duration)
	if err != nil {
		return RuleBuildResult{}, err
	}
	fn, err := buildUpdateValidUntil(in.SmartAccountAddress, rule.ID, &validUntil)
	if err != nil {
		return RuleBuildResult{}, err
	}
	built, err := s.build(ctx, st, fn)
	if err != nil {
		return RuleBuildResult{}, err
	}
	return RuleBuildResult{BuildAuthTransactionResult: built, RuleID: rule.ID, RuleValidUntil: &validUntil}, nil
}

// ── confirm ─────────────────────────────────────────────────────────────────

// adminAccountFunctions are the account calls Confirm accepts.
var adminAccountFunctions = map[string]bool{
	"add_context_rule": true, "remove_context_rule": true,
	"update_context_rule_valid_until": true, "update_context_rule_name": true,
	"add_signer": true, "remove_signer": true, "batch_add_signer": true,
	"add_policy": true, "remove_policy": true,
}

// adminPolicyFunctions are the policy calls Confirm accepts, by policy kind.
var adminPolicyFunctions = map[PolicyKind]string{
	PolicyThreshold:     "set_threshold",
	PolicySpendingLimit: "set_spending_limit",
}

// ConfirmRuleResult reports a confirmed rule change.
type ConfirmRuleResult struct {
	Function string
	// RuleID is the rule the change applied to: the new rule's id for
	// add_context_rule.
	RuleID uint32
	// Purpose is that rule's indexed purpose (session, allowance, ...), or
	// "" when it isn't indexed.
	Purpose string
}

// ConfirmRuleChange checks that txHash settled successfully and was an
// admin call on account (or a policy setter for account), then re-indexes
// the account from chain. It never trusts the client's account of the
// change: the index is rebuilt from what the chain now holds, so confirming
// twice, or confirming a change someone else made, is harmless.
func (s *RuleAdminService) ConfirmRuleChange(ctx context.Context, account, txHash string) (ConfirmRuleResult, error) {
	inv, meta, err := s.tx.fetchSettledInvocation(ctx, txHash)
	if err != nil {
		return ConfirmRuleResult{}, err
	}
	res, err := s.classifyAdminInvocation(inv, account, meta)
	if err != nil {
		return ConfirmRuleResult{}, err
	}
	if _, err := s.indexer.IndexAccount(ctx, account); err != nil {
		return res, fmt.Errorf("%w: %w", ErrRuleIndexFailed, err)
	}
	s.recordConfirmedTx(ctx, account, txHash, res)
	s.describeConfirmed(ctx, account, &res)
	slog.Info("context rule change confirmed", "smartAccountAddress", account, "function", res.Function, "ruleId", res.RuleID, "purpose", res.Purpose)
	return res, nil
}

// recordConfirmedTx writes the transaction that created or removed a rule
// onto its index row. A failure only loses that history.
func (s *RuleAdminService) recordConfirmedTx(ctx context.Context, account, txHash string, res ConfirmRuleResult) {
	ruleID := sql.NullInt64{Int64: int64(res.RuleID), Valid: true}
	hash := sql.NullString{String: txHash, Valid: true}
	var err error
	switch res.Function {
	case "add_context_rule":
		err = s.q.SetContextRuleCreatedTx(ctx, db.SetContextRuleCreatedTxParams{SmartAccountAddress: account, RuleID: ruleID, CreatedTxHash: hash})
	case "remove_context_rule":
		err = s.q.SetContextRuleRemovedTx(ctx, db.SetContextRuleRemovedTxParams{SmartAccountAddress: account, RuleID: ruleID, RemovedTxHash: hash})
	default:
		return
	}
	if err != nil {
		slog.Error("record rule change transaction", "smartAccountAddress", account, "ruleId", res.RuleID, "function", res.Function, "err", err)
	}
}

// describeConfirmed fills in the purpose of the rule a confirmed change
// applied to, from the fresh index, and clears the build intent a new
// session or allowance held. A lookup failure only loses that detail.
func (s *RuleAdminService) describeConfirmed(ctx context.Context, account string, res *ConfirmRuleResult) {
	row, err := s.q.GetContextRuleByID(ctx, db.GetContextRuleByIDParams{
		SmartAccountAddress: account,
		RuleID:              sql.NullInt64{Int64: int64(res.RuleID), Valid: true},
	})
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err != nil {
		slog.Error("read confirmed rule", "smartAccountAddress", account, "ruleId", res.RuleID, "err", err)
		return
	}
	res.Purpose = row.Purpose
	if res.Function != "add_context_rule" || (row.Purpose != RulePurposeSession && row.Purpose != RulePurposeAllowance) {
		return
	}
	var signers []indexedSigner
	if err := json.Unmarshal(row.Signers, &signers); err != nil || len(signers) == 0 {
		return
	}
	s.releaseIntent(ctx, ruleIntentKey(account, row.Purpose, row.ScopeTarget.String, signers[0].KeyDataHex))
}

func (s *RuleAdminService) classifyAdminInvocation(inv decodedInvocation, account, meta string) (ConfirmRuleResult, error) {
	accountID, err := contractIDFromAddress(account)
	if err != nil {
		return ConfirmRuleResult{}, invalidRuleParams("smart account %q is not a contract address", account)
	}
	res := ConfirmRuleResult{Function: inv.FunctionName}

	if inv.ContractID == accountID {
		if !adminAccountFunctions[inv.FunctionName] {
			return ConfirmRuleResult{}, ErrChainCallMismatch
		}
		if inv.FunctionName == "add_context_rule" {
			id, err := extractReturnContextRuleID(meta)
			if err != nil {
				return ConfirmRuleResult{}, fmt.Errorf("extract new rule id: %w", err)
			}
			res.RuleID = id
			return res, nil
		}
		if len(inv.Args) == 0 || inv.Args[0].Type != xdr.ScValTypeScvU32 || inv.Args[0].U32 == nil {
			return ConfirmRuleResult{}, ErrChainCallMismatch
		}
		res.RuleID = uint32(*inv.Args[0].U32)
		return res, nil
	}

	// A policy setter: (value, context_rule, smart_account).
	policy, err := strkey.Encode(strkey.VersionByteContract, inv.ContractID[:])
	if err != nil {
		return ConfirmRuleResult{}, ErrChainCallMismatch
	}
	if fn, ok := adminPolicyFunctions[s.registry.Kind(policy)]; !ok || fn != inv.FunctionName || len(inv.Args) != 3 {
		return ConfirmRuleResult{}, ErrChainCallMismatch
	}
	accountVal, err := scAddress(account)
	if err != nil || !scValEqual(inv.Args[2], accountVal) {
		return ConfirmRuleResult{}, ErrChainCallMismatch
	}
	id, ok := scMapGet(inv.Args[1], "id")
	if !ok || id.Type != xdr.ScValTypeScvU32 || id.U32 == nil {
		return ConfirmRuleResult{}, ErrChainCallMismatch
	}
	res.RuleID = uint32(*id.U32)
	return res, nil
}

// ── list ────────────────────────────────────────────────────────────────────

// RuleView is one rule as GET …/rules returns it.
type RuleView struct {
	RuleID      uint32
	Name        string
	Purpose     string
	ScopeKind   string
	ScopeTarget string
	Signers     []indexedSigner
	Policies    []PolicyView
	ValidUntil  *uint32
	// ExpiresAtEstimate is derived from the ledger close time; nil when the
	// rule never expires.
	ExpiresAtEstimate *time.Time
	Expired           bool
}

// PolicyView is an installed policy with its current settings, read live
// from the policy contract. Settings are nil when the kind is unknown or the
// read failed (logged; the list still returns).
type PolicyView struct {
	indexedPolicy
	Threshold     *uint32
	AllowedFns    []string
	SpendingLimit *SpendingLimitView
}

// SpendingLimitView is an allowance's limit, period and what it has spent
// in the current window, all in the token's smallest unit.
type SpendingLimitView struct {
	Limit         string
	PeriodLedgers uint32
	SpentInWindow string
}

// ListRules returns the account's active rules from the index, indexing it
// first if it has never been indexed. Policy settings are read from chain.
func (s *RuleAdminService) ListRules(ctx context.Context, account string) ([]RuleView, error) {
	rows, err := s.q.ListActiveContextRules(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("list indexed rules: %w", err)
	}
	if len(rows) == 0 {
		// Never index an address latch-api doesn't serve.
		if err := s.RequireKnownAccount(ctx, account); err != nil {
			return nil, err
		}
		if _, err := s.indexer.IndexAccount(ctx, account); err != nil {
			return nil, fmt.Errorf("index account: %w", err)
		}
		if rows, err = s.q.ListActiveContextRules(ctx, account); err != nil {
			return nil, fmt.Errorf("list indexed rules: %w", err)
		}
	}
	ledger, err := s.currentLedger(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now()

	views := make([]RuleView, 0, len(rows))
	for _, row := range rows {
		v := RuleView{
			RuleID:      uint32(row.RuleID.Int64),
			Name:        row.Name,
			Purpose:     row.Purpose,
			ScopeKind:   row.ScopeKind,
			ScopeTarget: row.ScopeTarget.String,
		}
		if err := json.Unmarshal(row.Signers, &v.Signers); err != nil {
			return nil, fmt.Errorf("decode signers of rule %d: %w", v.RuleID, err)
		}
		var policies []indexedPolicy
		if err := json.Unmarshal(row.Policies, &policies); err != nil {
			return nil, fmt.Errorf("decode policies of rule %d: %w", v.RuleID, err)
		}
		if row.ValidUntilLedger.Valid {
			vu := uint32(row.ValidUntilLedger.Int64)
			v.ValidUntil = &vu
			v.Expired = vu < ledger
			at := now.Add(time.Duration(int64(vu)-int64(ledger)) * ledgerCloseSeconds * time.Second)
			v.ExpiresAtEstimate = &at
		}
		v.Policies = make([]PolicyView, len(policies))
		for i, p := range policies {
			v.Policies[i] = s.policyView(ctx, account, v.RuleID, p)
		}
		views = append(views, v)
	}
	return views, nil
}

func (s *RuleAdminService) policyView(ctx context.Context, account string, ruleID uint32, p indexedPolicy) PolicyView {
	v := PolicyView{indexedPolicy: p}
	var err error
	switch p.Kind {
	case PolicyThreshold, PolicyWeightedThreshold:
		var t uint32
		if t, err = s.policies.GetThreshold(ctx, p.Address, ruleID, account); err == nil {
			v.Threshold = &t
		}
	case PolicySession:
		v.AllowedFns, err = s.policies.GetAllowedFns(ctx, p.Address, ruleID, account)
	case PolicySpendingLimit:
		var data SpendingLimitData
		if data, err = s.policies.GetSpendingLimitData(ctx, p.Address, ruleID, account); err == nil {
			ledger, lerr := s.currentLedger(ctx)
			if lerr != nil {
				err = lerr
				break
			}
			v.SpendingLimit = &SpendingLimitView{
				Limit:         data.SpendingLimit.String(),
				PeriodLedgers: data.PeriodLedgers,
				SpentInWindow: data.SpentInWindow(ledger).String(),
			}
		}
	default:
		return v
	}
	if err != nil {
		slog.Warn("read policy settings for rule list", "smartAccountAddress", account, "ruleId", ruleID, "policyKind", p.Kind, "err", err)
	}
	return v
}

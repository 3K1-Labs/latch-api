package webapp

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	db "github.com/latch/backend/internal/db/generated"
	"github.com/latch/backend/internal/service"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// Rule purposes recorded in webapp.context_rules.purpose.
const (
	RulePurposeAdmin     = "admin"
	RulePurposeBackup    = "backup"
	RulePurposeSend      = "send"
	RulePurposeSession   = "session"
	RulePurposeAllowance = "allowance"
	RulePurposeMultisig  = "multisig"
	RulePurposeUnknown   = "unknown"
)

// ContextRuleIndexer writes an account's on-chain context rules into
// webapp.context_rules. The chain is always the source of truth: every write
// is a fresh chain read, so re-indexing is idempotent and repairs any drift.
type ContextRuleIndexer struct {
	rules    *ContextRulesService
	sqlDB    *sql.DB
	q        *db.Queries
	registry *PolicyRegistry
}

func NewContextRuleIndexer(rules *ContextRulesService, sqlDB *sql.DB, q *db.Queries, registry *PolicyRegistry) *ContextRuleIndexer {
	return &ContextRuleIndexer{rules: rules, sqlDB: sqlDB, q: q, registry: registry}
}

type indexedSigner struct {
	Kind            string  `json:"kind"`
	VerifierAddress string  `json:"verifier_address,omitempty"`
	KeyDataHex      string  `json:"key_data_hex,omitempty"`
	GAddress        string  `json:"g_address,omitempty"`
	SignerID        *uint32 `json:"signer_id,omitempty"`
}

type indexedPolicy struct {
	Kind     PolicyKind `json:"kind"`
	Address  string     `json:"address"`
	PolicyID *uint32    `json:"policy_id,omitempty"`
}

// IndexAccount reads the account's rules from chain and records them. When
// the scan saw every live rule, rows for rules no longer on chain are marked
// removed in the same transaction; after a partial scan (the 64-id cap) or an
// empty one (an RPC that couldn't read the account), nothing is marked
// removed. It returns how many live rules were recorded.
func (x *ContextRuleIndexer) IndexAccount(ctx context.Context, account string) (int, error) {
	rules, complete, err := x.rules.listAllContextRules(ctx, account)
	if err != nil {
		return 0, fmt.Errorf("read context rules for %s: %w", account, err)
	}
	backupIDs, err := x.q.ListBackupSignerRuleIDs(ctx, account)
	if err != nil {
		return 0, fmt.Errorf("list backup signer rules for %s: %w", account, err)
	}
	backups := map[uint32]bool{}
	for _, id := range backupIDs {
		backups[uint32(id)] = true
	}

	rows := make([]db.UpsertActiveContextRuleParams, 0, len(rules))
	for _, rule := range rules {
		row, err := x.indexRow(account, rule, backups)
		if err != nil {
			return 0, err
		}
		rows = append(rows, row)
	}

	tx, err := x.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	qtx := x.q.WithTx(tx)

	if complete && len(rules) > 0 {
		if err := qtx.MarkAccountContextRulesRemoved(ctx, account); err != nil {
			return 0, fmt.Errorf("mark rules removed for %s: %w", account, err)
		}
	} else {
		slog.Warn("context rule index skipped removal: chain read was partial or empty",
			"smartAccountAddress", account, "rulesFound", len(rules), "complete", complete)
	}
	for _, row := range rows {
		if err := qtx.UpsertActiveContextRule(ctx, row); err != nil {
			return 0, fmt.Errorf("upsert rule %d for %s: %w", row.RuleID.Int64, account, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit rule index for %s: %w", account, err)
	}
	return len(rows), nil
}

func (x *ContextRuleIndexer) indexRow(account string, rule ContextRuleSummary, backups map[uint32]bool) (db.UpsertActiveContextRuleParams, error) {
	signers := make([]indexedSigner, len(rule.Signers))
	for i, sg := range rule.Signers {
		signers[i] = indexedSigner{Kind: sg.Kind, VerifierAddress: sg.VerifierAddress, KeyDataHex: sg.KeyDataHex, GAddress: sg.GAddress}
		if i < len(rule.SignerIDs) {
			signers[i].SignerID = &rule.SignerIDs[i]
		}
	}
	policies := make([]indexedPolicy, len(rule.Policies))
	kinds := make([]PolicyKind, len(rule.Policies))
	for i, addr := range rule.Policies {
		kinds[i] = x.registry.Kind(addr)
		policies[i] = indexedPolicy{Kind: kinds[i], Address: addr}
		if i < len(rule.PolicyIDs) {
			policies[i].PolicyID = &rule.PolicyIDs[i]
		}
	}
	signersJSON, err := json.Marshal(signers)
	if err != nil {
		return db.UpsertActiveContextRuleParams{}, fmt.Errorf("encode signers of rule %d: %w", rule.ID, err)
	}
	policiesJSON, err := json.Marshal(policies)
	if err != nil {
		return db.UpsertActiveContextRuleParams{}, fmt.Errorf("encode policies of rule %d: %w", rule.ID, err)
	}

	scopeKind, scopeTarget := ruleScope(rule)
	row := db.UpsertActiveContextRuleParams{
		SmartAccountAddress: account,
		RuleID:              sql.NullInt64{Int64: int64(rule.ID), Valid: true},
		Purpose:             rulePurpose(rule, backups[rule.ID], kinds),
		ScopeKind:           scopeKind,
		ScopeTarget:         sql.NullString{String: scopeTarget, Valid: scopeTarget != ""},
		Name:                rule.Name,
		Signers:             signersJSON,
		Policies:            policiesJSON,
	}
	if rule.ValidUntil != nil {
		row.ValidUntilLedger = sql.NullInt64{Int64: int64(*rule.ValidUntil), Valid: true}
	}
	return row, nil
}

// ruleScope returns the rule's scope kind and its target: the contract for
// CallContract, the wasm hash (hex) for CreateContract.
func ruleScope(rule ContextRuleSummary) (kind, target string) {
	switch {
	case rule.IsDefault:
		return "default", ""
	case rule.CallContractAddress != "":
		return "call_contract", rule.CallContractAddress
	}
	if ct, ok := scMapGet(rule.Raw, "context_type"); ok && ct.Type == xdr.ScValTypeScvVec && ct.Vec != nil && *ct.Vec != nil {
		if v := **ct.Vec; len(v) == 2 && v[1].Type == xdr.ScValTypeScvBytes && v[1].Bytes != nil {
			return "create_contract", hex.EncodeToString(*v[1].Bytes)
		}
	}
	return "create_contract", ""
}

// rulePurpose infers what a rule is for from what the chain shows. A purpose
// recorded by the flow that created the rule takes precedence over this (see
// UpsertActiveContextRule).
func rulePurpose(rule ContextRuleSummary, isBackup bool, policyKinds []PolicyKind) string {
	has := func(k PolicyKind) bool { return slices.Contains(policyKinds, k) }
	switch {
	case isBackup:
		return RulePurposeBackup
	case rule.IsDefault && (has(PolicyThreshold) || has(PolicyWeightedThreshold)):
		return RulePurposeMultisig
	case rule.IsDefault && rule.Name == "default" && len(policyKinds) == 0:
		return RulePurposeAdmin
	case rule.CallContractAddress != "" && has(PolicySession):
		return RulePurposeSession
	case rule.CallContractAddress != "" && has(PolicySpendingLimit):
		return RulePurposeAllowance
	case rule.CallContractAddress != "" && len(policyKinds) == 0 && strings.HasPrefix(rule.Name, "send-"):
		return RulePurposeSend
	default:
		return RulePurposeUnknown
	}
}

// ── event-driven sync ────────────────────────────────────────────────────────

// ruleEventNames are the smart-account events that change a rule's signers,
// policies, scope metadata or existence (stellar-accounts 0.7.2).
var ruleEventNames = []string{
	"context_rule_added", "context_rule_meta_updated", "context_rule_removed",
	"signer_added", "signer_removed", "policy_added", "policy_removed",
}

// ruleEventPageSize bounds one getEvents call.
const ruleEventPageSize = 1000

type ruleEventsRPC interface {
	GetEvents(ctx context.Context, rpcURL string, params service.GetEventsParams) (*service.EventsResult, error)
	GetLatestLedger(ctx context.Context, rpcURL string) (int64, error)
}

type accountIndexer interface {
	IndexAccount(ctx context.Context, account string) (int, error)
}

// ContextRuleSync follows rule-change events on chain and re-indexes each
// affected account latch-api knows of. It catches changes made outside
// latch-api (another client, the CLI) as well as its own.
type ContextRuleSync struct {
	rpc     ruleEventsRPC
	rpcURL  string
	q       *db.Queries
	indexer accountIndexer
}

func NewContextRuleSync(rpc ruleEventsRPC, rpcURL string, q *db.Queries, indexer accountIndexer) *ContextRuleSync {
	return &ContextRuleSync{rpc: rpc, rpcURL: rpcURL, q: q, indexer: indexer}
}

// SyncResult reports one sweep.
type SyncResult struct {
	FromLedger int64 // first ledger read
	ToLedger   int64 // last ledger now applied
	Events     int
	Reindexed  int
}

// ruleEventFilters matches every rule event from any contract; accounts
// latch-api doesn't serve are dropped after the read. Each filter takes at
// most five topic matchers.
func ruleEventFilters() ([]service.EventFilter, error) {
	var matchers [][]string
	for _, name := range ruleEventNames {
		sym, err := xdr.MarshalBase64(scSymbol(name))
		if err != nil {
			return nil, fmt.Errorf("encode topic %s: %w", name, err)
		}
		matchers = append(matchers, []string{sym, "*"}) // [name, context_rule_id]
	}
	var filters []service.EventFilter
	for chunk := range slices.Chunk(matchers, 5) {
		filters = append(filters, service.EventFilter{Type: "contract", Topics: chunk})
	}
	return filters, nil
}

// Run applies one page of rule events after the stored cursor. With no
// cursor yet it starts at the latest ledger: history before that is the
// backfill's job. The cursor only advances once every affected account has
// been re-indexed, so a failed sweep is retried in full.
func (s *ContextRuleSync) Run(ctx context.Context) (SyncResult, error) {
	last, err := s.q.GetContextRuleSyncLedger(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		latest, err := s.rpc.GetLatestLedger(ctx, s.rpcURL)
		if err != nil {
			return SyncResult{}, fmt.Errorf("get latest ledger: %w", err)
		}
		if err := s.q.SetContextRuleSyncLedger(ctx, latest); err != nil {
			return SyncResult{}, fmt.Errorf("start sync cursor: %w", err)
		}
		return SyncResult{FromLedger: latest, ToLedger: latest}, nil
	}
	if err != nil {
		return SyncResult{}, fmt.Errorf("read sync cursor: %w", err)
	}

	filters, err := ruleEventFilters()
	if err != nil {
		return SyncResult{}, err
	}
	start := last + 1
	res, err := s.rpc.GetEvents(ctx, s.rpcURL, service.GetEventsParams{
		StartLedger: start,
		Filters:     filters,
		Pagination:  service.EventPagination{Limit: ruleEventPageSize},
	})
	if err != nil {
		return SyncResult{FromLedger: start}, fmt.Errorf("get rule events from ledger %d: %w", start, err)
	}
	if res.LatestLedger < last {
		// An RPC behind the cursor has nothing new; don't move backwards.
		return SyncResult{FromLedger: start, ToLedger: last}, nil
	}

	result := SyncResult{FromLedger: start, Events: len(res.Events)}
	var errs []error
	for _, account := range eventAccounts(res.Events) {
		known, err := s.q.IsKnownSmartAccount(ctx, account)
		if err != nil {
			errs = append(errs, fmt.Errorf("check account %s: %w", account, err))
			continue
		}
		if !known.Valid || !known.Bool {
			continue
		}
		if _, err := s.indexer.IndexAccount(ctx, account); err != nil {
			errs = append(errs, err)
			continue
		}
		result.Reindexed++
	}
	if len(errs) > 0 {
		return result, fmt.Errorf("re-index after rule events: %w", errors.Join(errs...))
	}

	next := nextSyncLedger(last, res)
	if err := s.q.SetContextRuleSyncLedger(ctx, next); err != nil {
		return result, fmt.Errorf("advance sync cursor: %w", err)
	}
	result.ToLedger = next
	return result, nil
}

// nextSyncLedger is the last ledger whose events are fully applied. A full
// page may stop partway through a ledger, so the sweep resumes at that
// ledger (re-indexing is idempotent). A ledger with more rule events than a
// page holds can't be resumed that way; it is skipped with a warning.
func nextSyncLedger(last int64, res *service.EventsResult) int64 {
	if len(res.Events) < ruleEventPageSize {
		return res.LatestLedger
	}
	lastEvent := res.Events[len(res.Events)-1].Ledger
	if lastEvent > last+1 {
		return lastEvent - 1
	}
	slog.Warn("context rule sync: one ledger holds more rule events than a page; some may be skipped until the next backfill",
		"ledger", lastEvent)
	return lastEvent
}

// eventAccounts returns the distinct emitting contracts, in first-seen order.
func eventAccounts(events []service.SorobanEvent) []string {
	seen := map[string]bool{}
	var out []string
	for _, ev := range events {
		if ev.ContractID == "" || seen[ev.ContractID] {
			continue
		}
		seen[ev.ContractID] = true
		out = append(out, ev.ContractID)
	}
	return out
}

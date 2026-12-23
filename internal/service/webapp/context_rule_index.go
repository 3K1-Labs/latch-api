package webapp

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	db "github.com/latch/backend/internal/db/generated"
	"github.com/latch/backend/internal/metrics"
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

	// Signer index for the shared multisig service (msig.wallet_signers).
	// Off until EnableSignerIndex is called.
	signerIndex      bool
	webauthnVerifier string
	ed25519Verifier  string
	policies         *PolicyReader
}

// EnableSignerIndex makes IndexAccount also write msig.wallet_signers and a
// multisig wallet's threshold, in the same transaction as the rules
// (backend guide B3).
func (x *ContextRuleIndexer) EnableSignerIndex(webauthnVerifier, ed25519Verifier string, policies *PolicyReader) {
	x.signerIndex = true
	x.webauthnVerifier, x.ed25519Verifier, x.policies = webauthnVerifier, ed25519Verifier, policies
}

// multisigThreshold returns the Default rule and threshold that make the
// account a multisig wallet: 2+ signers and the threshold policy. ok is
// false for anything else, including a personal wallet with backup signers
// (those sit on their own rules, not on the Default rule).
func (x *ContextRuleIndexer) multisigThreshold(ctx context.Context, account string, rules []ContextRuleSummary, latest uint32) (rule ContextRuleSummary, threshold uint32, ok bool, err error) {
	for _, r := range rules {
		if !r.IsDefault || r.IsExpired(latest) || len(r.Signers) < minAccountSigners {
			continue
		}
		for _, p := range r.Policies {
			if x.registry.Kind(p) != PolicyThreshold {
				continue
			}
			t, err := x.policies.GetThreshold(ctx, p, r.ID, account)
			if err != nil {
				return ContextRuleSummary{}, 0, false, err
			}
			return r, t, true, nil
		}
	}
	return ContextRuleSummary{}, 0, false, nil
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
//
// Deploy, confirm and the sync can index one account at once. Each read is
// stamped with the latest ledger taken just before it, and the write is
// dropped when the account's stored stamp is newer, so a slow read that
// commits last never overwrites a newer one.
func (x *ContextRuleIndexer) IndexAccount(ctx context.Context, account string) (int, error) {
	readLedger, err := x.rules.soroban.GetLatestLedger(ctx, x.rules.rpcURL)
	if err != nil {
		return 0, fmt.Errorf("get latest ledger before reading %s: %w", account, err)
	}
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

	var msigRule ContextRuleSummary
	var msigThreshold uint32
	isMultisig, thresholdKnown := false, true
	if x.signerIndex && complete && len(rules) > 0 {
		msigRule, msigThreshold, isMultisig, err = x.multisigThreshold(ctx, account, rules, uint32(readLedger)) //nolint:gosec // ledger sequences fit in uint32
		if err != nil {
			// Index the signers anyway; leave the wallet's threshold as it was.
			slog.Warn("signer index: threshold read failed", "smartAccountAddress", account, "err", err)
			thresholdKnown = false
		}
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

	indexedLedger, err := qtx.LockContextRuleAccount(ctx, account)
	if err != nil {
		return 0, fmt.Errorf("lock index watermark for %s: %w", account, err)
	}
	if indexedLedger > readLedger {
		slog.Info("context rule index dropped a stale read",
			"smartAccountAddress", account, "readLedger", readLedger, "indexedLedger", indexedLedger)
		return 0, nil
	}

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
	if x.signerIndex && complete && len(rules) > 0 {
		if err := x.writeSignerIndex(ctx, qtx, account, rules, readLedger, msigRule, msigThreshold, isMultisig, thresholdKnown); err != nil {
			return 0, err
		}
	}
	// An empty read (an RPC that couldn't read the account) wrote nothing,
	// so it must not claim the watermark: that would drop a concurrent,
	// slightly older read that did see the rules.
	if len(rows) > 0 {
		if err := qtx.SetContextRuleAccountLedger(ctx, db.SetContextRuleAccountLedgerParams{
			SmartAccountAddress: account, IndexedLedger: readLedger,
		}); err != nil {
			return 0, fmt.Errorf("set index watermark for %s: %w", account, err)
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

// ruleEventPageSize bounds one getEvents call; ruleEventMaxPages bounds how
// many pages one sweep reads before applying them.
const (
	ruleEventPageSize = 1000
	ruleEventMaxPages = 10
)

// syncRetryBatch is how many retry-set accounts one sweep re-indexes;
// syncRetryMaxAttempts is how many failed re-indexes drop an account from it.
const (
	syncRetryBatch       = 20
	syncRetryMaxAttempts = 5
)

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
//
// One instance sweeps at a time (a Postgres advisory lock). An account that
// fails to re-index goes to a retry set rather than holding the cursor back,
// so one bad account can't stall the sync past the RPC's event retention.
type ContextRuleSync struct {
	rpc     ruleEventsRPC
	rpcURL  string
	sqlDB   *sql.DB
	indexer accountIndexer
}

func NewContextRuleSync(rpc ruleEventsRPC, rpcURL string, sqlDB *sql.DB, indexer accountIndexer) *ContextRuleSync {
	return &ContextRuleSync{rpc: rpc, rpcURL: rpcURL, sqlDB: sqlDB, indexer: indexer}
}

// SyncResult reports one sweep.
type SyncResult struct {
	FromLedger int64 // first ledger read
	ToLedger   int64 // last ledger now applied
	Events     int
	Reindexed  int  // accounts re-indexed, from events and the retry set
	Failed     int  // accounts that failed and are in the retry set
	Skipped    bool // another instance holds the sync lock
	Reset      bool // event history had expired; every account was queued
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

// Run applies the rule events after the stored cursor, then works through
// the retry set. With no cursor yet it starts at the latest ledger: history
// before that is the backfill's job. An instance that can't take the sync
// lock skips the sweep.
func (s *ContextRuleSync) Run(ctx context.Context) (SyncResult, error) {
	conn, err := s.sqlDB.Conn(ctx)
	if err != nil {
		return SyncResult{}, fmt.Errorf("get sync connection: %w", err)
	}
	defer func() { _ = conn.Close() }()
	q := db.New(conn)

	locked, err := q.TryContextRuleSyncLock(ctx)
	if err != nil {
		return SyncResult{}, fmt.Errorf("take sync lock: %w", err)
	}
	if !locked {
		return SyncResult{Skipped: true}, nil
	}
	defer func() {
		if _, err := q.UnlockContextRuleSync(context.WithoutCancel(ctx)); err != nil {
			// A session lock left on a pooled connection would block every
			// later sweep: discard the connection, which releases it.
			slog.Error("release context rule sync lock; discarding connection", "err", err)
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	return s.sweep(ctx, q)
}

func (s *ContextRuleSync) sweep(ctx context.Context, q *db.Queries) (SyncResult, error) {
	last, err := q.GetContextRuleSyncLedger(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		latest, err := s.rpc.GetLatestLedger(ctx, s.rpcURL)
		if err != nil {
			return SyncResult{}, fmt.Errorf("get latest ledger: %w", err)
		}
		if err := q.SetContextRuleSyncLedger(ctx, latest); err != nil {
			return SyncResult{}, fmt.Errorf("start sync cursor: %w", err)
		}
		metrics.ContextRuleSyncLastSuccess.SetToCurrentTime()
		return SyncResult{FromLedger: latest, ToLedger: latest}, nil
	}
	if err != nil {
		return SyncResult{}, fmt.Errorf("read sync cursor: %w", err)
	}

	start := last + 1
	events, latest, full, err := s.readEvents(ctx, start)
	if isOutsideEventRetention(err) {
		return s.resetCursor(ctx, q, start, err)
	}
	if err != nil {
		return SyncResult{FromLedger: start}, fmt.Errorf("get rule events from ledger %d: %w", start, err)
	}
	if latest < last {
		// An RPC behind the cursor has nothing new; don't move backwards.
		metrics.ContextRuleSyncLastSuccess.SetToCurrentTime()
		return SyncResult{FromLedger: start, ToLedger: last}, nil
	}

	result := SyncResult{FromLedger: start, Events: len(events)}
	done := map[string]bool{}
	for _, account := range eventAccounts(events) {
		done[account] = true
		if err := s.syncAccount(ctx, q, account, &result); err != nil {
			return result, err
		}
	}

	next := nextSyncLedger(last, events, latest, full)
	if err := q.SetContextRuleSyncLedger(ctx, next); err != nil {
		return result, fmt.Errorf("advance sync cursor: %w", err)
	}
	result.ToLedger = next

	if err := s.retryFailed(ctx, q, done, &result); err != nil {
		return result, err
	}
	metrics.ContextRuleSyncReindexedTotal.Add(float64(result.Reindexed))
	metrics.ContextRuleSyncFailuresTotal.Add(float64(result.Failed))
	metrics.ContextRuleSyncLastSuccess.SetToCurrentTime()
	return result, nil
}

// readEvents reads rule events from start, paging by cursor until a short
// page or ruleEventMaxPages. full reports the last page was full, so more
// events may follow.
func (s *ContextRuleSync) readEvents(ctx context.Context, start int64) (events []service.SorobanEvent, latest int64, full bool, err error) {
	filters, err := ruleEventFilters()
	if err != nil {
		return nil, 0, false, err
	}
	params := service.GetEventsParams{StartLedger: start, Filters: filters, Pagination: service.EventPagination{Limit: ruleEventPageSize}}
	for page := 0; page < ruleEventMaxPages; page++ {
		res, err := s.rpc.GetEvents(ctx, s.rpcURL, params)
		if err != nil {
			return nil, 0, false, err
		}
		events = append(events, res.Events...)
		latest = res.LatestLedger
		full = len(res.Events) >= ruleEventPageSize
		if !full {
			break
		}
		params = service.GetEventsParams{Filters: filters, Pagination: service.EventPagination{
			Limit: ruleEventPageSize, Cursor: res.Events[len(res.Events)-1].ID,
		}}
	}
	return events, latest, full, nil
}

// isOutsideEventRetention reports an RPC refusing a start ledger older than
// the events it still holds.
func isOutsideEventRetention(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "startledger must be between")
}

// resetCursor recovers from a cursor older than the RPC's event retention:
// the events in between are gone, so the cursor moves to the latest ledger
// and every known account is queued for a re-index through the retry set.
func (s *ContextRuleSync) resetCursor(ctx context.Context, q *db.Queries, start int64, cause error) (SyncResult, error) {
	latest, err := s.rpc.GetLatestLedger(ctx, s.rpcURL)
	if err != nil {
		return SyncResult{FromLedger: start}, fmt.Errorf("get latest ledger after expired history: %w", err)
	}
	queued, err := q.QueueKnownAccountsForSync(ctx)
	if err != nil {
		return SyncResult{FromLedger: start}, fmt.Errorf("queue accounts after expired history: %w", err)
	}
	if err := q.SetContextRuleSyncLedger(ctx, latest); err != nil {
		return SyncResult{FromLedger: start}, fmt.Errorf("reset sync cursor: %w", err)
	}
	slog.Warn("context rule sync cursor was past the RPC's event retention; reset to the latest ledger and queued every known account for re-index",
		"fromLedger", start, "toLedger", latest, "queued", queued, "cause", cause)
	metrics.ContextRuleSyncLastSuccess.SetToCurrentTime()
	return SyncResult{FromLedger: start, ToLedger: latest, Reset: true}, nil
}

// syncAccount re-indexes account if latch-api serves it. A failure goes to
// the retry set; only a failure to record that is returned.
func (s *ContextRuleSync) syncAccount(ctx context.Context, q *db.Queries, account string, result *SyncResult) error {
	err := s.reindexKnown(ctx, q, account, result)
	if err == nil {
		return nil
	}
	result.Failed++
	return s.recordFailure(ctx, q, account, err)
}

func (s *ContextRuleSync) reindexKnown(ctx context.Context, q *db.Queries, account string, result *SyncResult) error {
	known, err := q.IsKnownSmartAccount(ctx, account)
	if err != nil {
		return fmt.Errorf("check account %s: %w", account, err)
	}
	if !known.Valid || !known.Bool {
		return nil
	}
	if _, err := s.indexer.IndexAccount(ctx, account); err != nil {
		return err
	}
	result.Reindexed++
	return nil
}

// recordFailure counts a failed re-index in the retry set, dropping the
// account (logged at Error) once it reaches syncRetryMaxAttempts.
func (s *ContextRuleSync) recordFailure(ctx context.Context, q *db.Queries, account string, cause error) error {
	msg := cause.Error()
	if len(msg) > 500 {
		msg = msg[:500]
	}
	attempts, err := q.RecordContextRuleSyncFailure(ctx, db.RecordContextRuleSyncFailureParams{SmartAccountAddress: account, LastError: msg})
	if err != nil {
		return fmt.Errorf("record sync failure for %s: %w", account, err)
	}
	if attempts < syncRetryMaxAttempts {
		slog.Warn("context rule re-index failed; will retry", "smartAccountAddress", account, "attempts", attempts, "err", cause)
		return nil
	}
	slog.Error("context rule re-index kept failing; dropped from the sync retry set (run the backfill for this account)",
		"smartAccountAddress", account, "attempts", attempts, "err", cause)
	if err := q.DeleteContextRuleSyncRetry(ctx, account); err != nil {
		return fmt.Errorf("drop %s from sync retries: %w", account, err)
	}
	return nil
}

// retryFailed re-indexes a batch of the retry set, skipping accounts this
// sweep already handled. A success (or an account no longer served) leaves
// the set; a failure counts another attempt.
func (s *ContextRuleSync) retryFailed(ctx context.Context, q *db.Queries, done map[string]bool, result *SyncResult) error {
	accounts, err := q.ListContextRuleSyncRetries(ctx, syncRetryBatch)
	if err != nil {
		return fmt.Errorf("list sync retries: %w", err)
	}
	for _, account := range accounts {
		if done[account] {
			continue
		}
		if err := s.reindexKnown(ctx, q, account, result); err != nil {
			result.Failed++
			if err := s.recordFailure(ctx, q, account, err); err != nil {
				return err
			}
			continue
		}
		if err := q.DeleteContextRuleSyncRetry(ctx, account); err != nil {
			return fmt.Errorf("clear sync retry for %s: %w", account, err)
		}
	}
	return nil
}

// nextSyncLedger is the last ledger whose events are fully applied. When the
// read stopped on a full page it may have stopped partway through a ledger,
// so the next sweep resumes at that ledger (re-indexing is idempotent). Only
// a single ledger holding more rule events than a whole sweep reads can't be
// resumed that way; it is passed with an Error log.
func nextSyncLedger(last int64, events []service.SorobanEvent, latest int64, full bool) int64 {
	if !full || len(events) == 0 {
		return latest
	}
	lastEvent := events[len(events)-1].Ledger
	if lastEvent > last+1 {
		return lastEvent - 1
	}
	slog.Error("context rule sync: one ledger holds more rule events than a sweep reads; run the backfill to cover it",
		"ledger", lastEvent, "eventsRead", len(events))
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

// writeSignerIndex replaces the account's msig.wallet_signers rows with the
// live rules' signers and records (or clears) its multisig threshold.
func (x *ContextRuleIndexer) writeSignerIndex(ctx context.Context, qtx *db.Queries, account string, rules []ContextRuleSummary, readLedger int64, msigRule ContextRuleSummary, threshold uint32, isMultisig, thresholdKnown bool) error {
	if err := qtx.MsigDeleteWalletSigners(ctx, account); err != nil {
		return fmt.Errorf("clear signer index for %s: %w", account, err)
	}
	latest := uint32(readLedger) //nolint:gosec // ledger sequences fit in uint32
	for _, rule := range rules {
		if rule.IsExpired(latest) {
			continue
		}
		for _, sg := range rule.Signers {
			o := ownerFromSigner(sg, x.webauthnVerifier, x.ed25519Verifier)
			if err := qtx.MsigInsertWalletSigner(ctx, db.MsigInsertWalletSignerParams{
				SmartAccountAddress: account,
				RuleID:              int64(rule.ID),
				SignerKey:           o.SignerKey,
				CredentialID:        sql.NullString{String: o.CredentialID, Valid: o.CredentialID != ""},
				IsDefaultRule:       rule.IsDefault,
				IndexedLedger:       readLedger,
			}); err != nil {
				return fmt.Errorf("index signer of rule %d for %s: %w", rule.ID, account, err)
			}
		}
	}
	now := time.Now().UnixMilli()
	switch {
	case !thresholdKnown:
		return nil
	case isMultisig:
		return qtx.MsigUpsertWalletChainState(ctx, db.MsigUpsertWalletChainStateParams{
			Address:       account,
			Threshold:     sql.NullInt32{Int32: int32(threshold), Valid: true}, //nolint:gosec // thresholds are at most the signer count
			DefaultRuleID: sql.NullInt64{Int64: int64(msigRule.ID), Valid: true},
			IndexedLedger: readLedger,
			UpdatedAt:     now,
		})
	default:
		return qtx.MsigClearWalletThreshold(ctx, db.MsigClearWalletThresholdParams{Address: account, UpdatedAt: now})
	}
}

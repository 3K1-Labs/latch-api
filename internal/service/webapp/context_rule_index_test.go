package webapp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"testing"

	sqlmock "github.com/DATA-DOG/go-sqlmock"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/latch/backend/internal/service"
	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	sqlListBackupRuleIDs = regexp.QuoteMeta("SELECT context_rule_id::BIGINT AS context_rule_id FROM webapp.account_signers")
	sqlMarkRemoved       = regexp.QuoteMeta("UPDATE webapp.context_rules\nSET status = 'removed'")
	sqlUpsertRule        = regexp.QuoteMeta("INSERT INTO webapp.context_rules")
	sqlGetSyncLedger     = regexp.QuoteMeta("SELECT last_ledger FROM webapp.context_rule_sync")
	sqlSetSyncLedger     = regexp.QuoteMeta("INSERT INTO webapp.context_rule_sync")
	sqlIsKnownAccount    = regexp.QuoteMeta("SELECT EXISTS (SELECT 1 FROM webapp.context_rules")
	sqlLockAccount       = regexp.QuoteMeta("INSERT INTO webapp.context_rule_accounts")
	sqlSetAccountLedger  = regexp.QuoteMeta("UPDATE webapp.context_rule_accounts")
)

// testReadLedger is the latest ledger the indexer's fake RPC reports.
const testReadLedger = int64(1000)

func watermarkRow(v int64) *sqlmock.Rows {
	return sqlmock.NewRows([]string{"indexed_ledger"}).AddRow(v)
}

// expectIndexTx expects the watermark lock that opens an index write.
func expectIndexTx(m sqlmock.Sqlmock) {
	m.ExpectBegin()
	m.ExpectQuery(sqlLockAccount).WillReturnRows(watermarkRow(0))
}

// expectIndexCommit expects the watermark update and commit that close it.
func expectIndexCommit(m sqlmock.Sqlmock) *sqlmock.ExpectedCommit {
	m.ExpectExec(sqlSetAccountLedger).WithArgs(sqlmock.AnyArg(), testReadLedger).WillReturnResult(sqlmock.NewResult(0, 1))
	return m.ExpectCommit()
}

func newIndexerForTest(t *testing.T, registry *PolicyRegistry, responses ...*xdr.ScVal) (*ContextRuleIndexer, sqlmock.Sqlmock) {
	t.Helper()
	sqlDB, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	rules, _ := gapRulesService(t, ledgerAt(testReadLedger), responses...)
	if registry == nil {
		registry, err = NewPolicyRegistry(nil)
		require.NoError(t, err)
	}
	return NewContextRuleIndexer(rules, sqlDB, db.New(sqlDB), registry), mock
}

func TestIndexAccount_WritesEveryLiveRule(t *testing.T) {
	account, asset := testContractAddress(t), testContractAddress(t)
	admin := withRuleFields(buildTestRuleScVal("default", true, "", delegatedSignerScVal(t, testGAddress)),
		scMapEntry("signer_ids", scVec(scU32(0))))
	send := buildTestRuleScVal("send-usdc", false, asset, delegatedSignerScVal(t, testGAddress))
	backup := expiresAt(buildTestRuleScVal("backup", true, "", delegatedSignerScVal(t, testGAddress)), 900)

	// Live ids 0, 2, 3: the gap at 1 is a removed rule.
	indexer, mock := newIndexerForTest(t, nil, scValPtr(scU32(3)), &admin, nil, &send, &backup)
	mock.ExpectQuery(sqlListBackupRuleIDs).WithArgs(account).
		WillReturnRows(sqlmock.NewRows([]string{"context_rule_id"}).AddRow(int64(3)))
	expectIndexTx(mock)
	mock.ExpectExec(sqlMarkRemoved).WithArgs(account).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(sqlUpsertRule).
		WithArgs(account, int64(0), RulePurposeAdmin, "default", nil, "default", nil, sqlmock.AnyArg(), []byte("[]")).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(sqlUpsertRule).
		WithArgs(account, int64(2), RulePurposeSend, "call_contract", asset, "send-usdc", nil, sqlmock.AnyArg(), []byte("[]")).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(sqlUpsertRule).
		WithArgs(account, int64(3), RulePurposeBackup, "default", nil, "backup", int64(900), sqlmock.AnyArg(), []byte("[]")).
		WillReturnResult(sqlmock.NewResult(0, 1))
	expectIndexCommit(mock)

	n, err := indexer.IndexAccount(context.Background(), account)
	require.NoError(t, err)
	assert.Equal(t, 3, n)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestIndexAccount_NoRemovalWithoutAFullRead(t *testing.T) {
	account := testContractAddress(t)
	admin := buildTestRuleScVal("default", true, "")

	t.Run("empty read", func(t *testing.T) {
		indexer, mock := newIndexerForTest(t, nil, scValPtr(scU32(0)))
		mock.ExpectQuery(sqlListBackupRuleIDs).WillReturnRows(sqlmock.NewRows([]string{"context_rule_id"}))
		expectIndexTx(mock)
		// No watermark write: an empty read must not drop a concurrent,
		// slightly older read that saw the rules (sqlmock fails on any
		// unexpected Exec).
		mock.ExpectCommit()
		n, err := indexer.IndexAccount(context.Background(), account)
		require.NoError(t, err)
		assert.Equal(t, 0, n)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("scan hit its cap", func(t *testing.T) {
		responses := []*xdr.ScVal{scValPtr(scU32(2)), &admin}
		for i := 1; i < maxContextRuleScan; i++ {
			responses = append(responses, nil)
		}
		indexer, mock := newIndexerForTest(t, nil, responses...)
		mock.ExpectQuery(sqlListBackupRuleIDs).WillReturnRows(sqlmock.NewRows([]string{"context_rule_id"}))
		expectIndexTx(mock)
		mock.ExpectExec(sqlUpsertRule).WillReturnResult(sqlmock.NewResult(0, 1))
		expectIndexCommit(mock)
		n, err := indexer.IndexAccount(context.Background(), account)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

func TestIndexAccount_Errors(t *testing.T) {
	account := testContractAddress(t)
	admin := buildTestRuleScVal("default", true, "")
	boom := errors.New("db down")
	live := func() []*xdr.ScVal { return []*xdr.ScVal{scValPtr(scU32(1)), &admin} }
	noBackups := func(m sqlmock.Sqlmock) {
		m.ExpectQuery(sqlListBackupRuleIDs).WillReturnRows(sqlmock.NewRows([]string{"context_rule_id"}))
	}

	tests := []struct {
		name    string
		expect  func(sqlmock.Sqlmock)
		wantErr string
	}{
		{"backup lookup fails", func(m sqlmock.Sqlmock) { m.ExpectQuery(sqlListBackupRuleIDs).WillReturnError(boom) }, "list backup signer rules"},
		{"begin fails", func(m sqlmock.Sqlmock) { noBackups(m); m.ExpectBegin().WillReturnError(boom) }, "begin tx"},
		{"watermark lock fails", func(m sqlmock.Sqlmock) {
			noBackups(m)
			m.ExpectBegin()
			m.ExpectQuery(sqlLockAccount).WillReturnError(boom)
			m.ExpectRollback()
		}, "lock index watermark"},
		{"watermark update fails", func(m sqlmock.Sqlmock) {
			noBackups(m)
			expectIndexTx(m)
			m.ExpectExec(sqlMarkRemoved).WillReturnResult(sqlmock.NewResult(0, 0))
			m.ExpectExec(sqlUpsertRule).WillReturnResult(sqlmock.NewResult(0, 1))
			m.ExpectExec(sqlSetAccountLedger).WillReturnError(boom)
			m.ExpectRollback()
		}, "set index watermark"},
		{"mark fails", func(m sqlmock.Sqlmock) {
			noBackups(m)
			expectIndexTx(m)
			m.ExpectExec(sqlMarkRemoved).WillReturnError(boom)
			m.ExpectRollback()
		}, "mark rules removed"},
		{"upsert fails", func(m sqlmock.Sqlmock) {
			noBackups(m)
			expectIndexTx(m)
			m.ExpectExec(sqlMarkRemoved).WillReturnResult(sqlmock.NewResult(0, 0))
			m.ExpectExec(sqlUpsertRule).WillReturnError(boom)
			m.ExpectRollback()
		}, "upsert rule 0"},
		{"commit fails", func(m sqlmock.Sqlmock) {
			noBackups(m)
			expectIndexTx(m)
			m.ExpectExec(sqlMarkRemoved).WillReturnResult(sqlmock.NewResult(0, 0))
			m.ExpectExec(sqlUpsertRule).WillReturnResult(sqlmock.NewResult(0, 1))
			expectIndexCommit(m).WillReturnError(boom)
		}, "commit rule index"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			indexer, mock := newIndexerForTest(t, nil, live()...)
			tc.expect(mock)
			_, err := indexer.IndexAccount(context.Background(), account)
			require.ErrorContains(t, err, tc.wantErr)
			require.NoError(t, mock.ExpectationsWereMet())
		})
	}

	t.Run("chain read fails", func(t *testing.T) {
		sqlDB, _, err := sqlmock.New()
		require.NoError(t, err)
		defer sqlDB.Close()
		rpc := &errAfterNFakeRPC{t: t, errAfter: 1}
		rpc.latestLedgerFn = func(context.Context, string) (int64, error) { return testReadLedger, nil }
		registry, err := NewPolicyRegistry(nil)
		require.NoError(t, err)
		indexer := NewContextRuleIndexer(NewContextRulesService(rpc, "https://rpc.example.com", nil), sqlDB, db.New(sqlDB), registry)
		_, err = indexer.IndexAccount(context.Background(), account)
		require.ErrorContains(t, err, "read context rules")
	})
}

// F8: two re-indexes of one account race. The newer read (ledger 1000)
// commits first; the older read (ledger 900) commits second and is dropped,
// so the newer state remains.
func TestIndexAccount_StaleReadIsDropped(t *testing.T) {
	account := testContractAddress(t)
	admin := buildTestRuleScVal("default", true, "")
	live := []*xdr.ScVal{scValPtr(scU32(1)), &admin}

	newer, mock := newIndexerForTest(t, nil, live...)
	mock.ExpectQuery(sqlListBackupRuleIDs).WillReturnRows(sqlmock.NewRows([]string{"context_rule_id"}))
	expectIndexTx(mock)
	mock.ExpectExec(sqlMarkRemoved).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(sqlUpsertRule).WillReturnResult(sqlmock.NewResult(0, 1))
	expectIndexCommit(mock)
	n, err := newer.IndexAccount(context.Background(), account)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	require.NoError(t, mock.ExpectationsWereMet())

	// The older read finds the watermark at 1000 and writes nothing.
	sqlDB, mock2, err := sqlmock.New()
	require.NoError(t, err)
	defer sqlDB.Close()
	rules, _ := gapRulesService(t, ledgerAt(900), live...)
	registry, err := NewPolicyRegistry(nil)
	require.NoError(t, err)
	older := NewContextRuleIndexer(rules, sqlDB, db.New(sqlDB), registry)
	mock2.ExpectQuery(sqlListBackupRuleIDs).WillReturnRows(sqlmock.NewRows([]string{"context_rule_id"}))
	mock2.ExpectBegin()
	mock2.ExpectQuery(sqlLockAccount).WithArgs(account).WillReturnRows(watermarkRow(testReadLedger))
	mock2.ExpectRollback()
	n, err = older.IndexAccount(context.Background(), account)
	require.NoError(t, err)
	assert.Zero(t, n)
	require.NoError(t, mock2.ExpectationsWereMet(), "no rule row is touched")

	t.Run("latest ledger read fails", func(t *testing.T) {
		sqlDB, _, err := sqlmock.New()
		require.NoError(t, err)
		defer sqlDB.Close()
		rules, _ := gapRulesService(t, func() (int64, error) { return 0, errors.New("rpc down") })
		_, err = NewContextRuleIndexer(rules, sqlDB, db.New(sqlDB), registry).IndexAccount(context.Background(), account)
		require.ErrorContains(t, err, "get latest ledger")
	})
}

func TestIndexRow_EncodesSignersAndPolicies(t *testing.T) {
	session := testContractAddress(t)
	sessionVal, err := scAddress(session)
	require.NoError(t, err)
	unknown := testContractAddress(t)
	unknownVal, err := scAddress(unknown)
	require.NoError(t, err)
	registry, err := NewPolicyRegistry(map[PolicyKind]string{PolicySession: session})
	require.NoError(t, err)
	target := testContractAddress(t)
	raw := withRuleFields(buildTestRuleScVal("game", false, target, delegatedSignerScVal(t, testGAddress)),
		scMapEntry("signer_ids", scVec(scU32(4))),
		scMapEntry("policies", scVec(sessionVal, unknownVal)),
		scMapEntry("policy_ids", scVec(scU32(1), scU32(2))),
	)
	x := &ContextRuleIndexer{registry: registry}

	row, err := x.indexRow("C-account", parseContextRuleSummary(6, raw), nil)
	require.NoError(t, err)
	assert.Equal(t, RulePurposeSession, row.Purpose)
	assert.Equal(t, sql.NullString{String: target, Valid: true}, row.ScopeTarget)

	var signers []indexedSigner
	require.NoError(t, json.Unmarshal(row.Signers, &signers))
	require.Len(t, signers, 1)
	assert.Equal(t, "Delegated", signers[0].Kind)
	assert.Equal(t, testGAddress, signers[0].GAddress)
	require.NotNil(t, signers[0].SignerID)
	assert.Equal(t, uint32(4), *signers[0].SignerID)

	var policies []indexedPolicy
	require.NoError(t, json.Unmarshal(row.Policies, &policies))
	require.Len(t, policies, 2)
	assert.Equal(t, PolicySession, policies[0].Kind)
	assert.Equal(t, PolicyUnknown, policies[1].Kind)
	assert.Equal(t, unknown, policies[1].Address)
	assert.Equal(t, uint32(2), *policies[1].PolicyID)
}

func TestRulePurpose(t *testing.T) {
	target := testContractAddress(t)
	def := ContextRuleSummary{IsDefault: true, Name: "default"}
	tests := []struct {
		name     string
		rule     ContextRuleSummary
		isBackup bool
		kinds    []PolicyKind
		want     string
	}{
		{"backup wins over everything", def, true, nil, RulePurposeBackup},
		{"rule 0 admin", def, false, nil, RulePurposeAdmin},
		{"multisig threshold", def, false, []PolicyKind{PolicyThreshold}, RulePurposeMultisig},
		{"multisig weighted", def, false, []PolicyKind{PolicyWeightedThreshold}, RulePurposeMultisig},
		{"default with an unknown policy", def, false, []PolicyKind{PolicyUnknown}, RulePurposeUnknown},
		{"other default rule", ContextRuleSummary{IsDefault: true, Name: "extra"}, false, nil, RulePurposeUnknown},
		{"session", ContextRuleSummary{CallContractAddress: target, Name: "game"}, false, []PolicyKind{PolicySession}, RulePurposeSession},
		{"allowance", ContextRuleSummary{CallContractAddress: target, Name: "usdc"}, false, []PolicyKind{PolicySpendingLimit}, RulePurposeAllowance},
		{"owner send rule", ContextRuleSummary{CallContractAddress: target, Name: "send-usdc"}, false, nil, RulePurposeSend},
		{"send-named rule with a policy", ContextRuleSummary{CallContractAddress: target, Name: "send-usdc"}, false, []PolicyKind{PolicyUnknown}, RulePurposeUnknown},
		{"other contract rule", ContextRuleSummary{CallContractAddress: target, Name: "x"}, false, nil, RulePurposeUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rulePurpose(tc.rule, tc.isBackup, tc.kinds))
		})
	}
}

func TestRuleScope(t *testing.T) {
	target := testContractAddress(t)
	createRaw := scMap(scMapEntry("context_type", scVec(scSymbol("CreateContract"), scBytes([]byte{0xde, 0xad}))))
	tests := []struct {
		name       string
		rule       ContextRuleSummary
		wantKind   string
		wantTarget string
	}{
		{"default", ContextRuleSummary{IsDefault: true}, "default", ""},
		{"call contract", ContextRuleSummary{CallContractAddress: target}, "call_contract", target},
		{"create contract", ContextRuleSummary{Raw: createRaw}, "create_contract", "dead"},
		{"create contract without a hash", ContextRuleSummary{Raw: scMap()}, "create_contract", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, target := ruleScope(tc.rule)
			assert.Equal(t, tc.wantKind, kind)
			assert.Equal(t, tc.wantTarget, target)
		})
	}
}

// ── sync ─────────────────────────────────────────────────────────────────────

type fakeRuleEventsRPC struct {
	latest    int64
	latestErr error
	// pages answers successive GetEvents calls; events is shorthand for one.
	pages     []*service.EventsResult
	events    *service.EventsResult
	eventsErr error
	gotParams []service.GetEventsParams
}

func (f *fakeRuleEventsRPC) GetEvents(_ context.Context, _ string, p service.GetEventsParams) (*service.EventsResult, error) {
	f.gotParams = append(f.gotParams, p)
	if f.eventsErr != nil {
		return nil, f.eventsErr
	}
	if len(f.pages) > 0 {
		page := f.pages[0]
		f.pages = f.pages[1:]
		return page, nil
	}
	return f.events, nil
}

func (f *fakeRuleEventsRPC) GetLatestLedger(context.Context, string) (int64, error) {
	return f.latest, f.latestErr
}

type fakeIndexer struct {
	indexed []string
	failFor string
}

func (f *fakeIndexer) IndexAccount(_ context.Context, account string) (int, error) {
	if account == f.failFor {
		return 0, errors.New("rpc down")
	}
	f.indexed = append(f.indexed, account)
	return 1, nil
}

var (
	sqlSyncLock      = regexp.QuoteMeta("SELECT pg_try_advisory_lock(")
	sqlSyncUnlock    = regexp.QuoteMeta("SELECT pg_advisory_unlock(")
	sqlRecordRetry   = regexp.QuoteMeta("INSERT INTO webapp.context_rule_sync_retry (smart_account_address, last_error)")
	sqlListRetries   = regexp.QuoteMeta("SELECT smart_account_address FROM webapp.context_rule_sync_retry")
	sqlDeleteRetry   = regexp.QuoteMeta("DELETE FROM webapp.context_rule_sync_retry")
	sqlQueueAccounts = regexp.QuoteMeta("INSERT INTO webapp.context_rule_sync_retry (smart_account_address, attempts, last_error)")
)

func newSyncForTest(t *testing.T, rpc *fakeRuleEventsRPC, idx *fakeIndexer) (*ContextRuleSync, sqlmock.Sqlmock) {
	t.Helper()
	sqlDB, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	return NewContextRuleSync(rpc, "https://rpc.example.com", sqlDB, idx), mock
}

func ledgerRow(v int64) *sqlmock.Rows {
	return sqlmock.NewRows([]string{"last_ledger"}).AddRow(v)
}

func knownRow(known bool) *sqlmock.Rows {
	return sqlmock.NewRows([]string{"column_1"}).AddRow(known)
}

func boolRow(col string, v bool) *sqlmock.Rows {
	return sqlmock.NewRows([]string{col}).AddRow(v)
}

func retryRows(accounts ...string) *sqlmock.Rows {
	rows := sqlmock.NewRows([]string{"smart_account_address"})
	for _, a := range accounts {
		rows.AddRow(a)
	}
	return rows
}

func attemptsRow(n int32) *sqlmock.Rows {
	return sqlmock.NewRows([]string{"attempts"}).AddRow(n)
}

// expectLocked expects the sweep to take the sync lock and read the cursor.
func expectLocked(m sqlmock.Sqlmock, cursor int64) {
	m.ExpectQuery(sqlSyncLock).WillReturnRows(boolRow("locked", true))
	m.ExpectQuery(sqlGetSyncLedger).WillReturnRows(ledgerRow(cursor))
}

func expectUnlock(m sqlmock.Sqlmock) {
	m.ExpectQuery(sqlSyncUnlock).WillReturnRows(boolRow("unlocked", true))
}

func TestContextRuleSync_FirstRunStartsAtLatest(t *testing.T) {
	sync, mock := newSyncForTest(t, &fakeRuleEventsRPC{latest: 500}, &fakeIndexer{})
	mock.ExpectQuery(sqlSyncLock).WillReturnRows(boolRow("locked", true))
	mock.ExpectQuery(sqlGetSyncLedger).WillReturnError(sql.ErrNoRows)
	mock.ExpectExec(sqlSetSyncLedger).WithArgs(int64(500)).WillReturnResult(sqlmock.NewResult(0, 1))
	expectUnlock(mock)

	res, err := sync.Run(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int64(500), res.ToLedger)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestContextRuleSync_ReindexesKnownAccounts(t *testing.T) {
	known, stranger := testContractAddress(t), testContractAddress(t)
	rpc := &fakeRuleEventsRPC{events: &service.EventsResult{
		LatestLedger: 140,
		Events: []service.SorobanEvent{
			{ContractID: known, Ledger: 101},
			{ContractID: stranger, Ledger: 102},
			{ContractID: known, Ledger: 103}, // same account twice: indexed once
		},
	}}
	idx := &fakeIndexer{}
	sync, mock := newSyncForTest(t, rpc, idx)
	expectLocked(mock, 100)
	mock.ExpectQuery(sqlIsKnownAccount).WithArgs(known).WillReturnRows(knownRow(true))
	mock.ExpectQuery(sqlIsKnownAccount).WithArgs(stranger).WillReturnRows(knownRow(false))
	mock.ExpectExec(sqlSetSyncLedger).WithArgs(int64(140)).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(sqlListRetries).WithArgs(int32(syncRetryBatch)).WillReturnRows(retryRows())
	expectUnlock(mock)

	res, err := sync.Run(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{known}, idx.indexed)
	assert.Equal(t, SyncResult{FromLedger: 101, ToLedger: 140, Events: 3, Reindexed: 1}, res)
	require.Len(t, rpc.gotParams, 1)
	assert.Equal(t, int64(101), rpc.gotParams[0].StartLedger)
	assert.Equal(t, ruleEventPageSize, rpc.gotParams[0].Pagination.Limit)
	require.NoError(t, mock.ExpectationsWereMet())
}

// F7: a failing account goes to the retry set and the cursor still advances.
func TestContextRuleSync_FailedAccountDoesNotBlockCursor(t *testing.T) {
	bad, good := testContractAddress(t), testContractAddress(t)
	rpc := &fakeRuleEventsRPC{events: &service.EventsResult{
		LatestLedger: 140,
		Events:       []service.SorobanEvent{{ContractID: bad, Ledger: 101}, {ContractID: good, Ledger: 102}},
	}}
	idx := &fakeIndexer{failFor: bad}
	sync, mock := newSyncForTest(t, rpc, idx)
	expectLocked(mock, 100)
	mock.ExpectQuery(sqlIsKnownAccount).WithArgs(bad).WillReturnRows(knownRow(true))
	mock.ExpectQuery(sqlRecordRetry).WithArgs(bad, "rpc down").WillReturnRows(attemptsRow(1))
	mock.ExpectQuery(sqlIsKnownAccount).WithArgs(good).WillReturnRows(knownRow(true))
	mock.ExpectExec(sqlSetSyncLedger).WithArgs(int64(140)).WillReturnResult(sqlmock.NewResult(0, 1))
	// The account that just failed is in the retry set but not retried twice in one sweep.
	mock.ExpectQuery(sqlListRetries).WillReturnRows(retryRows(bad))
	expectUnlock(mock)

	res, err := sync.Run(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{good}, idx.indexed)
	assert.Equal(t, SyncResult{FromLedger: 101, ToLedger: 140, Events: 2, Reindexed: 1, Failed: 1}, res)
	require.NoError(t, mock.ExpectationsWereMet())
}

// F7: later sweeps work through the retry set.
func TestContextRuleSync_RetrySet(t *testing.T) {
	fixed, stillBad, gone, lastTry := testContractAddress(t), testContractAddress(t), testContractAddress(t), testContractAddress(t)
	idx := &failingIndexer{fail: map[string]bool{stillBad: true, lastTry: true}}
	sqlDB, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer sqlDB.Close()
	sync := NewContextRuleSync(&fakeRuleEventsRPC{events: &service.EventsResult{LatestLedger: 110}}, "https://rpc.example.com", sqlDB, idx)

	expectLocked(mock, 100)
	mock.ExpectExec(sqlSetSyncLedger).WithArgs(int64(110)).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(sqlListRetries).WillReturnRows(retryRows(fixed, stillBad, gone, lastTry))
	// fixed: re-indexed, leaves the set.
	mock.ExpectQuery(sqlIsKnownAccount).WithArgs(fixed).WillReturnRows(knownRow(true))
	mock.ExpectExec(sqlDeleteRetry).WithArgs(fixed).WillReturnResult(sqlmock.NewResult(0, 1))
	// stillBad: another attempt counted.
	mock.ExpectQuery(sqlIsKnownAccount).WithArgs(stillBad).WillReturnRows(knownRow(true))
	mock.ExpectQuery(sqlRecordRetry).WithArgs(stillBad, sqlmock.AnyArg()).WillReturnRows(attemptsRow(2))
	// gone: no longer served, leaves the set without a re-index.
	mock.ExpectQuery(sqlIsKnownAccount).WithArgs(gone).WillReturnRows(knownRow(false))
	mock.ExpectExec(sqlDeleteRetry).WithArgs(gone).WillReturnResult(sqlmock.NewResult(0, 1))
	// lastTry: out of attempts, dropped with an Error log.
	mock.ExpectQuery(sqlIsKnownAccount).WithArgs(lastTry).WillReturnRows(knownRow(true))
	mock.ExpectQuery(sqlRecordRetry).WithArgs(lastTry, sqlmock.AnyArg()).WillReturnRows(attemptsRow(syncRetryMaxAttempts))
	mock.ExpectExec(sqlDeleteRetry).WithArgs(lastTry).WillReturnResult(sqlmock.NewResult(0, 1))
	expectUnlock(mock)

	res, err := sync.Run(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{fixed}, idx.indexed)
	assert.Equal(t, 1, res.Reindexed)
	assert.Equal(t, 2, res.Failed)
	require.NoError(t, mock.ExpectationsWereMet())
}

type failingIndexer struct {
	fail    map[string]bool
	indexed []string
}

func (f *failingIndexer) IndexAccount(_ context.Context, account string) (int, error) {
	if f.fail[account] {
		return 0, errors.New("rpc down")
	}
	f.indexed = append(f.indexed, account)
	return 1, nil
}

// F7: a cursor past the RPC's event retention resets to the latest ledger
// and queues every known account instead of failing every sweep.
func TestContextRuleSync_RetentionReset(t *testing.T) {
	rpc := &fakeRuleEventsRPC{
		latest:    9000,
		eventsErr: errors.New("soroban rpc error -32600: startLedger must be between the oldest ledger: 5000 and the latest ledger: 9000 for this rpc instance."),
	}
	sync, mock := newSyncForTest(t, rpc, &fakeIndexer{})
	expectLocked(mock, 100)
	mock.ExpectExec(sqlQueueAccounts).WillReturnResult(sqlmock.NewResult(0, 42))
	mock.ExpectExec(sqlSetSyncLedger).WithArgs(int64(9000)).WillReturnResult(sqlmock.NewResult(0, 1))
	expectUnlock(mock)

	res, err := sync.Run(context.Background())
	require.NoError(t, err)
	assert.Equal(t, SyncResult{FromLedger: 101, ToLedger: 9000, Reset: true}, res)
	require.NoError(t, mock.ExpectationsWereMet())

	t.Run("queue fails: cursor kept", func(t *testing.T) {
		sync, mock := newSyncForTest(t, rpc, &fakeIndexer{})
		expectLocked(mock, 100)
		mock.ExpectExec(sqlQueueAccounts).WillReturnError(errors.New("db down"))
		expectUnlock(mock)
		_, err := sync.Run(context.Background())
		require.ErrorContains(t, err, "queue accounts after expired history")
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

// F7: only the instance holding the lock sweeps; the other does nothing.
func TestContextRuleSync_OneInstanceSweeps(t *testing.T) {
	rpc := &fakeRuleEventsRPC{events: &service.EventsResult{LatestLedger: 140}}
	idx := &fakeIndexer{}
	sync, mock := newSyncForTest(t, rpc, idx)
	mock.ExpectQuery(sqlSyncLock).WillReturnRows(boolRow("locked", false))

	res, err := sync.Run(context.Background())
	require.NoError(t, err)
	assert.True(t, res.Skipped)
	assert.Empty(t, rpc.gotParams, "no events are read")
	assert.Empty(t, idx.indexed)
	require.NoError(t, mock.ExpectationsWereMet())

	t.Run("lock query fails", func(t *testing.T) {
		sync, mock := newSyncForTest(t, rpc, idx)
		mock.ExpectQuery(sqlSyncLock).WillReturnError(errors.New("db down"))
		_, err := sync.Run(context.Background())
		require.ErrorContains(t, err, "take sync lock")
	})
	t.Run("a failed unlock still finishes the sweep", func(t *testing.T) {
		sync, mock := newSyncForTest(t, &fakeRuleEventsRPC{latest: 7}, idx)
		mock.ExpectQuery(sqlSyncLock).WillReturnRows(boolRow("locked", true))
		mock.ExpectQuery(sqlGetSyncLedger).WillReturnError(sql.ErrNoRows)
		mock.ExpectExec(sqlSetSyncLedger).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(sqlSyncUnlock).WillReturnError(errors.New("conn reset"))
		_, err := sync.Run(context.Background())
		require.NoError(t, err)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

// F7: a full page is followed by cursor paging, so a ledger with more rule
// events than one page is read in full rather than skipped.
func TestContextRuleSync_PagesThroughABusyLedger(t *testing.T) {
	a, b := testContractAddress(t), testContractAddress(t)
	full := make([]service.SorobanEvent, ruleEventPageSize)
	for i := range full {
		full[i] = service.SorobanEvent{ContractID: a, Ledger: 101, ID: fmt.Sprintf("e%d", i)}
	}
	rpc := &fakeRuleEventsRPC{pages: []*service.EventsResult{
		{LatestLedger: 120, Events: full},
		{LatestLedger: 120, Events: []service.SorobanEvent{{ContractID: b, Ledger: 101}}},
	}}
	idx := &fakeIndexer{}
	sync, mock := newSyncForTest(t, rpc, idx)
	expectLocked(mock, 100)
	mock.ExpectQuery(sqlIsKnownAccount).WithArgs(a).WillReturnRows(knownRow(true))
	mock.ExpectQuery(sqlIsKnownAccount).WithArgs(b).WillReturnRows(knownRow(true))
	mock.ExpectExec(sqlSetSyncLedger).WithArgs(int64(120)).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(sqlListRetries).WillReturnRows(retryRows())
	expectUnlock(mock)

	res, err := sync.Run(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{a, b}, idx.indexed, "the account past the first page is indexed too")
	assert.Equal(t, ruleEventPageSize+1, res.Events)
	require.Len(t, rpc.gotParams, 2)
	assert.Zero(t, rpc.gotParams[1].StartLedger, "a cursor page omits the start ledger")
	assert.Equal(t, fmt.Sprintf("e%d", ruleEventPageSize-1), rpc.gotParams[1].Pagination.Cursor)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestContextRuleSync_Errors(t *testing.T) {
	boom := errors.New("down")
	oneEvent := &service.EventsResult{LatestLedger: 110, Events: []service.SorobanEvent{{ContractID: "C1", Ledger: 101}}}
	tests := []struct {
		name    string
		rpc     *fakeRuleEventsRPC
		expect  func(sqlmock.Sqlmock)
		wantErr string
	}{
		{"cursor read fails", &fakeRuleEventsRPC{}, func(m sqlmock.Sqlmock) {
			m.ExpectQuery(sqlSyncLock).WillReturnRows(boolRow("locked", true))
			m.ExpectQuery(sqlGetSyncLedger).WillReturnError(boom)
		}, "read sync cursor"},
		{"first-run ledger fails", &fakeRuleEventsRPC{latestErr: boom}, func(m sqlmock.Sqlmock) {
			m.ExpectQuery(sqlSyncLock).WillReturnRows(boolRow("locked", true))
			m.ExpectQuery(sqlGetSyncLedger).WillReturnError(sql.ErrNoRows)
		}, "get latest ledger"},
		{"first-run cursor write fails", &fakeRuleEventsRPC{latest: 5}, func(m sqlmock.Sqlmock) {
			m.ExpectQuery(sqlSyncLock).WillReturnRows(boolRow("locked", true))
			m.ExpectQuery(sqlGetSyncLedger).WillReturnError(sql.ErrNoRows)
			m.ExpectExec(sqlSetSyncLedger).WillReturnError(boom)
		}, "start sync cursor"},
		{"events fail", &fakeRuleEventsRPC{eventsErr: boom}, func(m sqlmock.Sqlmock) {
			expectLocked(m, 100)
		}, "get rule events from ledger 101"},
		{"retention reset: latest ledger fails", &fakeRuleEventsRPC{eventsErr: errors.New("startLedger must be between"), latestErr: boom}, func(m sqlmock.Sqlmock) {
			expectLocked(m, 100)
		}, "get latest ledger after expired history"},
		{"known check fails and can't be recorded", &fakeRuleEventsRPC{events: oneEvent}, func(m sqlmock.Sqlmock) {
			expectLocked(m, 100)
			m.ExpectQuery(sqlIsKnownAccount).WillReturnError(boom)
			m.ExpectQuery(sqlRecordRetry).WithArgs("C1", sqlmock.AnyArg()).WillReturnError(boom)
		}, "record sync failure for C1"},
		{"cursor advance fails", &fakeRuleEventsRPC{events: &service.EventsResult{LatestLedger: 110}}, func(m sqlmock.Sqlmock) {
			expectLocked(m, 100)
			m.ExpectExec(sqlSetSyncLedger).WillReturnError(boom)
		}, "advance sync cursor"},
		{"retry list fails", &fakeRuleEventsRPC{events: &service.EventsResult{LatestLedger: 110}}, func(m sqlmock.Sqlmock) {
			expectLocked(m, 100)
			m.ExpectExec(sqlSetSyncLedger).WillReturnResult(sqlmock.NewResult(0, 1))
			m.ExpectQuery(sqlListRetries).WillReturnError(boom)
		}, "list sync retries"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sync, mock := newSyncForTest(t, tc.rpc, &fakeIndexer{})
			tc.expect(mock)
			expectUnlock(mock)
			_, err := sync.Run(context.Background())
			require.ErrorContains(t, err, tc.wantErr)
			require.NoError(t, mock.ExpectationsWereMet())
		})
	}

	t.Run("RPC behind the cursor: no change", func(t *testing.T) {
		sync, mock := newSyncForTest(t, &fakeRuleEventsRPC{events: &service.EventsResult{LatestLedger: 90}}, &fakeIndexer{})
		expectLocked(mock, 100)
		expectUnlock(mock)
		res, err := sync.Run(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int64(100), res.ToLedger)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

func TestNextSyncLedger(t *testing.T) {
	at := func(ledger int64, n int) []service.SorobanEvent {
		evs := make([]service.SorobanEvent, n)
		for i := range evs {
			evs[i].Ledger = ledger
		}
		return evs
	}
	tests := []struct {
		name   string
		events []service.SorobanEvent
		full   bool
		want   int64
	}{
		{"caught up", at(120, 3), false, 150},
		{"no events", nil, false, 150},
		{"stopped on a full page: resume at the last event's ledger", at(120, 5), true, 119},
		{"a sweep's worth inside one ledger: move past it", at(101, 5), true, 101},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, nextSyncLedger(100, tc.events, 150, tc.full))
		})
	}
}

func TestRuleEventFilters(t *testing.T) {
	filters, err := ruleEventFilters()
	require.NoError(t, err)
	var names []string
	for _, f := range filters {
		assert.Equal(t, "contract", f.Type)
		assert.LessOrEqual(t, len(f.Topics), 5)
		for _, m := range f.Topics {
			require.Len(t, m, 2)
			assert.Equal(t, "*", m[1])
			var sym xdr.ScVal
			require.NoError(t, xdr.SafeUnmarshalBase64(m[0], &sym))
			names = append(names, string(*sym.Sym))
		}
	}
	assert.Equal(t, ruleEventNames, names)
}

type chanIndexer struct {
	calls chan string
	err   error
	panic bool
}

func (c *chanIndexer) IndexAccount(ctx context.Context, account string) (int, error) {
	defer func() { c.calls <- account }()
	if _, ok := ctx.Deadline(); !ok {
		return 0, errors.New("no deadline")
	}
	if c.panic {
		panic("boom")
	}
	return 1, c.err
}

func TestIndexInBackground(t *testing.T) {
	t.Run("nil indexer is a no-op", func(t *testing.T) {
		(&SmartAccountService{}).indexInBackground("CACC")
	})
	for _, idx := range []*chanIndexer{
		{calls: make(chan string, 1)},
		{calls: make(chan string, 1), err: errors.New("rpc down")},
		{calls: make(chan string, 1), panic: true},
	} {
		s := &SmartAccountService{indexer: idx}
		s.indexInBackground("CACC")
		assert.Equal(t, "CACC", <-idx.calls)
	}
}

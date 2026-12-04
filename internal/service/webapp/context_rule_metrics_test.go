package webapp

import (
	"context"
	"testing"

	sqlmock "github.com/DATA-DOG/go-sqlmock"
	"github.com/latch/backend/internal/metrics"
	"github.com/latch/backend/internal/service"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// F15: the context-rule counters move where they should.
func TestContextRuleMetrics(t *testing.T) {
	ctx := context.Background()

	t.Run("contract errors by code", func(t *testing.T) {
		before := testutil.ToFloat64(metrics.ContextRuleContractErrorsTotal.WithLabelValues("3016"))
		_ = (&TransactionService{}).simulationError(ctx, "", "x", simFailure(3016))
		assert.Equal(t, before+1, testutil.ToFloat64(metrics.ContextRuleContractErrorsTotal.WithLabelValues("3016")))
	})

	t.Run("no usable rule", func(t *testing.T) {
		before := testutil.ToFloat64(metrics.ContextRuleSelectionFailuresTotal.WithLabelValues("no_usable_rule"))
		rules, _ := gapRulesService(t, nil, scValPtr(scU32(0)))
		_, _, err := rules.SelectRule(ctx, testContractAddress(t), SignerRef{}, "", "")
		require.ErrorIs(t, err, ErrNoUsableRule)
		assert.Equal(t, before+1, testutil.ToFloat64(metrics.ContextRuleSelectionFailuresTotal.WithLabelValues("no_usable_rule")))
	})

	t.Run("sync", func(t *testing.T) {
		reindexed := testutil.ToFloat64(metrics.ContextRuleSyncReindexedTotal)
		account := testContractAddress(t)
		sync, mock := newSyncForTest(t, &fakeRuleEventsRPC{events: &service.EventsResult{LatestLedger: 110, Events: []service.SorobanEvent{{ContractID: account, Ledger: 101}}}}, &fakeIndexer{})
		expectLocked(mock, 100)
		mock.ExpectQuery(sqlIsKnownAccount).WillReturnRows(knownRow(true))
		mock.ExpectExec(sqlSetSyncLedger).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(sqlListRetries).WillReturnRows(retryRows())
		expectUnlock(mock)
		_, err := sync.Run(ctx)
		require.NoError(t, err)
		assert.Equal(t, reindexed+1, testutil.ToFloat64(metrics.ContextRuleSyncReindexedTotal))
		assert.NotZero(t, testutil.ToFloat64(metrics.ContextRuleSyncLastSuccess))
	})
}

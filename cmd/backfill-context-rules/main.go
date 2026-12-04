// cmd/backfill-context-rules — reads every smart account latch-api knows of
// from chain and writes its context rules into webapp.context_rules.
//
// Usage (same environment as the server, run staging first):
//
//	go run ./cmd/backfill-context-rules
//
// It is idempotent: a second run with nothing changed on chain leaves the
// table as it was. It also lists every account with a Default rule that has
// several signers and no policy (context-rules guide §3.2): such a rule
// needs every one of its signers, which an owner who added a second key
// usually didn't intend. Those are for review with each owner; nothing is
// changed on chain, since any fix needs the owner's signature.
//
// It refuses to run against a database or RPC that belongs to the other
// network, the same way the server does.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/latch/backend/internal/config"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/latch/backend/internal/deployment"
	"github.com/latch/backend/internal/service"
	"github.com/latch/backend/internal/service/webapp"
	"github.com/latch/backend/internal/store"
)

// accountTimeout bounds the chain read and write for one account.
const accountTimeout = 60 * time.Second

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := store.NewPostgresPool(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("postgres: %v", err)
	}
	defer pool.Close()
	if err := deployment.CheckDatabase(ctx, pool, cfg.Network); err != nil {
		log.Fatalf("postgres: %v", err)
	}
	if err := deployment.CheckRPC(ctx, &http.Client{Timeout: 10 * time.Second}, cfg.SorobanRPCURL, cfg.Network); err != nil {
		log.Fatalf("soroban rpc: %v", err)
	}

	sqlDB := stdlib.OpenDBFromPool(pool)
	defer sqlDB.Close()
	queries := db.New(sqlDB)

	registry, err := webapp.NewPolicyRegistry(map[webapp.PolicyKind]string{
		webapp.PolicyThreshold:         cfg.ThresholdPolicyAddress,
		webapp.PolicyWeightedThreshold: cfg.WeightedThresholdPolicyAddress,
		webapp.PolicySession:           cfg.SessionPolicyAddress,
		webapp.PolicySpendingLimit:     cfg.SpendingLimitPolicyAddress,
	})
	if err != nil {
		log.Fatalf("policy registry: %v", err)
	}
	soroban := service.NewSorobanService()
	indexer := webapp.NewContextRuleIndexer(webapp.NewContextRulesService(soroban, cfg.SorobanRPCURL, registry), sqlDB, queries, registry)

	accounts, err := queries.ListKnownSmartAccounts(ctx)
	if err != nil {
		log.Fatalf("list smart accounts: %v", err)
	}
	slog.Info("context rule backfill starting", "network", cfg.Network, "accounts", len(accounts))

	var indexed, rules, failed int
	var allSignersRequired []string
	for _, account := range accounts {
		if ctx.Err() != nil {
			break
		}
		accountCtx, cancel := context.WithTimeout(ctx, accountTimeout)
		n, err := indexer.IndexAccount(accountCtx, account)
		cancel()
		if err != nil {
			failed++
			slog.Error("backfill account", "smartAccountAddress", account, "err", err)
			continue
		}
		indexed++
		rules += n

		flagged, err := hasAllSignersDefaultRule(ctx, queries, account)
		if err != nil {
			slog.Error("check account for all-signers Default rule", "smartAccountAddress", account, "err", err)
			continue
		}
		if flagged {
			allSignersRequired = append(allSignersRequired, account)
		}
	}

	for _, account := range allSignersRequired {
		slog.Warn("Default rule with several signers and no policy: every signer must sign; review with the owner", "smartAccountAddress", account)
	}

	slog.Info("context rule backfill finished", "accounts", len(accounts), "indexed", indexed, "rules", rules, "failed", failed, "allSignersRequired", len(allSignersRequired))
	if failed > 0 || ctx.Err() != nil {
		os.Exit(1)
	}
}

// hasAllSignersDefaultRule reports whether account has an active Default rule
// with more than one signer and no policy, read from the index just written.
func hasAllSignersDefaultRule(ctx context.Context, q *db.Queries, account string) (bool, error) {
	rows, err := q.ListActiveContextRules(ctx, account)
	if err != nil {
		return false, fmt.Errorf("list indexed rules: %w", err)
	}
	for _, row := range rows {
		if row.ScopeKind != "default" {
			continue
		}
		var signers, policies []json.RawMessage
		if err := json.Unmarshal(row.Signers, &signers); err != nil {
			return false, fmt.Errorf("decode signers of rule %d: %w", row.RuleID.Int64, err)
		}
		if err := json.Unmarshal(row.Policies, &policies); err != nil {
			return false, fmt.Errorf("decode policies of rule %d: %w", row.RuleID.Int64, err)
		}
		if len(signers) > 1 && len(policies) == 0 {
			return true, nil
		}
	}
	return false, nil
}

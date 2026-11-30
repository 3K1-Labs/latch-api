// cmd/backfill-context-rules — reads every smart account latch-api knows of
// from chain and writes its context rules into webapp.context_rules.
//
// Usage (same environment as the server, run staging first):
//
//	go run ./cmd/backfill-context-rules
//
// It is idempotent: a second run with nothing changed on chain leaves the
// table as it was. It refuses to run against a database or RPC that belongs
// to the other network, the same way the server does.
package main

import (
	"context"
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
	indexer := webapp.NewContextRuleIndexer(webapp.NewContextRulesService(soroban, cfg.SorobanRPCURL), sqlDB, queries, registry)

	accounts, err := queries.ListKnownSmartAccounts(ctx)
	if err != nil {
		log.Fatalf("list smart accounts: %v", err)
	}
	slog.Info("context rule backfill starting", "network", cfg.Network, "accounts", len(accounts))

	var indexed, rules, failed int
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
	}

	slog.Info("context rule backfill finished", "accounts", len(accounts), "indexed", indexed, "rules", rules, "failed", failed)
	if failed > 0 || ctx.Err() != nil {
		os.Exit(1)
	}
}

package webapp

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/redis/go-redis/v9"
)

// ErrRuleChangePending: the same session or allowance was built moments ago
// and its transaction may still be landing. The client confirms that one,
// or waits, rather than building a duplicate rule.
var ErrRuleChangePending = errors.New("this rule was just built and may still be landing; confirm it or try again in a few minutes")

// ruleIntentTTL is how long a built rule blocks an identical build: about
// the lifetime of its signed auth entry.
const ruleIntentTTL = 5 * time.Minute

// ruleIntentStore is the Redis subset rule intents use (*redis.Client).
type ruleIntentStore interface {
	SetNX(ctx context.Context, key string, value any, expiration time.Duration) *redis.BoolCmd
	Del(ctx context.Context, keys ...string) *redis.IntCmd
}

// ruleIntentKey names one rule a build is creating: the account, the kind
// (session or allowance), the contract it targets and the key it gives
// access to.
func ruleIntentKey(account, purpose, target, keyHex string) string {
	return "rule-intent:" + account + ":" + purpose + ":" + target + ":" + normalizeHex(keyHex)
}

// claimIntent records a new rule build under key, holding the build's auth
// digest. A key already held means an identical build is in flight. Redis
// being unavailable allows the build (logged): a duplicate rule is a
// nuisance, an outage of every build is worse.
func (s *RuleAdminService) claimIntent(ctx context.Context, key, authDigestHex string) error {
	if s.intents == nil {
		return nil
	}
	ok, err := s.intents.SetNX(ctx, key, authDigestHex, ruleIntentTTL).Result()
	if err != nil {
		slog.Error("rule intent check failed; allowing the build", "key", key, "err", err)
		return nil
	}
	if !ok {
		return ErrRuleChangePending
	}
	return nil
}

// releaseIntent clears key once the rule it guarded is confirmed on chain.
func (s *RuleAdminService) releaseIntent(ctx context.Context, key string) {
	if s.intents == nil {
		return
	}
	if err := s.intents.Del(ctx, key).Err(); err != nil {
		slog.Error("clear rule intent", "key", key, "err", err)
	}
}

// expiryDiffers reports whether an existing rule's expiry is more than an
// hour from the one a build of d from ledger would set, so the client can
// offer to extend it. A rule with no expiry always differs.
func (s *RuleAdminService) expiryDiffers(ledger uint32, d time.Duration, existing *uint32) bool {
	want, err := s.validUntilFor(ledger, d)
	if err != nil {
		return false
	}
	if existing == nil {
		return true
	}
	diff := int64(want) - int64(*existing)
	if diff < 0 {
		diff = -diff
	}
	return diff > int64(time.Hour/(ledgerCloseSeconds*time.Second))
}

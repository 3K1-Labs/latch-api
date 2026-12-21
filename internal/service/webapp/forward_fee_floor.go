package webapp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"time"

	"github.com/latch/backend/internal/service"
	"github.com/redis/go-redis/v9"
	"github.com/stellar/go-stellar-sdk/xdr"
)

const (
	feeFloorPrefix = "fwdfee:"
	// feeFloorTTL covers a user reviewing and signing again.
	feeFloorTTL = 10 * time.Minute
	// feeFloorMaxRaise bounds a floor to this many times the fresh quote. The
	// relayer prices a call before checking its signatures, so the figure
	// isn't proof the wallet's owner sent it.
	feeFloorMaxRaise = 4
	// feeTightPercent is the charged share of the signed maximum above which
	// a landed forward() logs a warning. The relayer first checks a
	// record-mode estimate, ~40% above what it charges, so refusals start
	// well before the charge itself reaches the maximum.
	feeTightPercent = 60
)

// feeFloorStore remembers, between a refused submit and the next build, what
// the relayer said a user-paid call costs.
type feeFloorStore interface {
	Set(ctx context.Context, key string, amount int64) error
	// Get returns 0 when nothing is remembered.
	Get(ctx context.Context, key string) (int64, error)
}

// ForwardFeeFloors is the Redis-backed feeFloorStore.
type ForwardFeeFloors struct {
	redis *redis.Client
}

func NewForwardFeeFloors(redisClient *redis.Client) *ForwardFeeFloors {
	return &ForwardFeeFloors{redis: redisClient}
}

func (f *ForwardFeeFloors) Set(ctx context.Context, key string, amount int64) error {
	if err := f.redis.Set(ctx, feeFloorPrefix+key, amount, feeFloorTTL).Err(); err != nil {
		return fmt.Errorf("store forward fee floor: %w", err)
	}
	return nil
}

func (f *ForwardFeeFloors) Get(ctx context.Context, key string) (int64, error) {
	amount, err := f.redis.Get(ctx, feeFloorPrefix+key).Int64()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read forward fee floor: %w", err)
	}
	return amount, nil
}

// feeFloorKey scopes a floor to one wallet doing one kind of action, paid in
// one token. Arguments are left out: a rebuilt swap has a new minimum output.
func feeFloorKey(wallet, feeToken, targetContract, targetFn string) string {
	return wallet + ":" + feeToken + ":" + targetContract + ":" + targetFn
}

// raiseToFeeFloor lifts a fresh quote to what the relayer last said this
// action needs plus a quarter, so signing again after "the network fee
// changed" doesn't repeat the maximum that was just refused.
func (s *TransactionService) raiseToFeeFloor(ctx context.Context, key string, quoted int64) int64 {
	if s.feeFloors == nil {
		return quoted
	}
	needed, err := s.feeFloors.Get(ctx, key)
	if err != nil {
		slog.Warn("gasless forward: read fee floor", "err", err)
		return quoted
	}
	return max(quoted, min(needed+needed/4, feeFloorMaxRaise*quoted))
}

// maxFeeTooLowNeeds reads the fee out of the relayer's max_fee_too_low
// message ("… needs 320405 XLM units, user allowed 303119"), its only source.
var maxFeeTooLowNeeds = regexp.MustCompile(`needs (\d+) `)

// rememberFeeFloor records what a refused forward() needed. Failing to only
// costs the next build its head start, so errors are logged, not returned.
func (s *TransactionService) rememberFeeFloor(ctx context.Context, wallet string, fn xdr.HostFunction, refusal error) {
	var gerr *service.GaslessError
	if s.feeFloors == nil || !errors.As(refusal, &gerr) || gerr.Code != "max_fee_too_low" {
		return
	}
	m := maxFeeTooLowNeeds.FindStringSubmatch(gerr.Message)
	if m == nil {
		slog.Warn("gasless forward: no fee in max_fee_too_low message", "message", gerr.Message)
		return
	}
	needed, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		slog.Warn("gasless forward: parse needed fee", "err", err)
		return
	}
	args := fn.MustInvokeContract().Args
	token, tokenErr := scValToAddressString(args[0])
	target, targetErr := scValToAddressString(args[4])
	targetFn, ok := args[5].GetSym()
	if tokenErr != nil || targetErr != nil || !ok {
		return // not a call this service built
	}
	if err := s.feeFloors.Set(ctx, feeFloorKey(wallet, token, target, string(targetFn)), needed); err != nil {
		slog.Warn("gasless forward: remember fee floor", "wallet", wallet, "err", err)
	}
}

// logForwardFee records the charged fee against the signed maximum, warning
// while there is still room so the estimate can be fixed before sends fail.
func logForwardFee(wallet string, fn xdr.HostFunction, rec service.GaslessRecord) {
	maxFee, ok := fn.MustInvokeContract().Args[2].GetI128()
	if !ok || maxFee.Hi != 0 || maxFee.Lo == 0 || rec.UserFee == nil {
		return
	}
	percent := float64(rec.UserFee.Amount) / float64(maxFee.Lo) * 100
	log := slog.Info
	if percent >= feeTightPercent {
		log = slog.Warn
	}
	log("gasless forward: fee charged", "wallet", wallet, "token", rec.UserFee.Symbol,
		"charged", rec.UserFee.Amount, "max", uint64(maxFee.Lo), "percentOfMax", int(percent), "tx", rec.TxHash)
}

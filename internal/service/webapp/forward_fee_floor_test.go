package webapp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/latch/backend/internal/service"
	"github.com/redis/go-redis/v9"
	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestFeeFloors(t *testing.T) (*ForwardFeeFloors, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })
	return NewForwardFeeFloors(client), mr
}

func TestForwardFeeFloors(t *testing.T) {
	floors, mr := newTestFeeFloors(t)
	ctx := context.Background()

	got, err := floors.Get(ctx, "k")
	require.NoError(t, err)
	assert.Zero(t, got, "nothing remembered")

	require.NoError(t, floors.Set(ctx, "k", 320_405))
	got, err = floors.Get(ctx, "k")
	require.NoError(t, err)
	assert.Equal(t, int64(320_405), got)

	mr.FastForward(feeFloorTTL)
	got, err = floors.Get(ctx, "k")
	require.NoError(t, err)
	assert.Zero(t, got, "expires")

	mr.Close()
	assert.Error(t, floors.Set(ctx, "k", 1))
	_, err = floors.Get(ctx, "k")
	assert.Error(t, err)
}

func feeTooLow(message string) error {
	return errors.Join(&service.GaslessError{HTTPStatus: 422, Code: "max_fee_too_low", Message: message}, service.ErrGaslessRefused)
}

// A send refused on its fee, then rebuilt: the second maximum must clear what
// the relayer said it needs (the figures are a real mainnet refusal).
func TestForward_RebuildAfterFeeRefusal(t *testing.T) {
	const quoted, needed = 303_119, 320_405
	wallet := testContractAddress(t)
	target := transferArgs(t, fwdXLMSAC, wallet, keypair.MustRandom().Address(), 1)
	needs := func(n int) string {
		return fmt.Sprintf("max_fee_amount does not cover the network fee: needs %d XLM units, user allowed %d", n, quoted)
	}

	tests := []struct {
		name    string
		refusal error
		want    int64
	}{
		{"starts from the needed fee plus a quarter", feeTooLow(needs(needed)), needed + needed/4},
		{"never lowers a fresh quote", feeTooLow(needs(10)), quoted},
		{"bounded to a multiple of the fresh quote", feeTooLow(needs(900_000_000)), feeFloorMaxRaise * quoted},
		{"unreadable message keeps the fresh quote", feeTooLow("fee too low"), quoted},
		{"overflowing figure keeps the fresh quote", feeTooLow("needs 99999999999999999999 XLM units"), quoted},
		{"other refusals keep the fresh quote", errors.Join(&service.GaslessError{Code: "simulation_failed", Message: needs(needed)}, service.ErrGaslessRefused), quoted},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGasless{err: tc.refusal, quotes: map[string]int64{fwdXLMSAC: quoted}}
			svc := newForwardService(t, g, withForwardRPC(t, &fakeSorobanRPC{}), defaultContextRulesService(t))
			svc.feeFloors, _ = newTestFeeFloors(t)
			ctx := context.Background()

			first, err := svc.planForward(ctx, wallet, target, "", nil)
			require.NoError(t, err)
			assert.Equal(t, fmt.Sprint(quoted), first.fee.MaxAmountRaw)

			_, err = svc.SubmitAuthEntries(ctx, forwardEnvelope(t, first.hostFunction), nil)
			require.ErrorIs(t, err, ErrFeeQuoteStale)

			second, err := svc.planForward(ctx, wallet, target, "", nil)
			require.NoError(t, err)
			assert.Equal(t, fmt.Sprint(tc.want), second.fee.MaxAmountRaw)

			otherWallet := testContractAddress(t)
			other, err := svc.planForward(ctx, otherWallet, transferArgs(t, fwdXLMSAC, otherWallet, wallet, 1), "", nil)
			require.NoError(t, err)
			assert.Equal(t, fmt.Sprint(quoted), other.fee.MaxAmountRaw, "another wallet is unaffected")
		})
	}
}

func TestForward_FeeFloorStoreDownDoesNotBlock(t *testing.T) {
	wallet := testContractAddress(t)
	g := &fakeGasless{err: feeTooLow("needs 320405 XLM units, user allowed 140000")}
	svc := newForwardService(t, g, withForwardRPC(t, &fakeSorobanRPC{}), defaultContextRulesService(t))
	floors, mr := newTestFeeFloors(t)
	svc.feeFloors = floors
	mr.Close()

	w, err := svc.planForward(context.Background(), wallet, transferArgs(t, fwdXLMSAC, wallet, keypair.MustRandom().Address(), 1), "", nil)
	require.NoError(t, err)
	assert.Equal(t, "140000", w.fee.MaxAmountRaw)
	_, err = svc.SubmitAuthEntries(context.Background(), forwardEnvelope(t, w.hostFunction), nil)
	assert.ErrorIs(t, err, ErrFeeQuoteStale)
}

func TestLogForwardFee(t *testing.T) {
	wallet := testContractAddress(t)
	hf, err := forwardHostFunction(testFeeForwarder, fwdXLMSAC, 100_000, 1120, transferArgs(t, fwdXLMSAC, wallet, wallet, 1), wallet, testExecutor)
	require.NoError(t, err)
	envelope := forwardEnvelope(t, hf)

	for _, tc := range []struct {
		name string
		fee  *service.GaslessUserFee
		want string
	}{
		{"comfortable", &service.GaslessUserFee{Symbol: "XLM", Amount: 59_999}, "level=INFO"},
		{"tight", &service.GaslessUserFee{Symbol: "XLM", Amount: 60_000}, "level=WARN"},
		{"relayer reported no fee", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			g := gaslessSuccess("h")
			g.rec.UserFee = tc.fee
			svc := newForwardService(t, g, withForwardRPC(t, &fakeSorobanRPC{}), defaultContextRulesService(t))
			_, err := svc.SubmitAuthEntries(context.Background(), envelope, nil)
			require.NoError(t, err)
			if tc.want == "" {
				assert.NotContains(t, buf.String(), "fee charged")
				return
			}
			assert.Contains(t, buf.String(), tc.want)
			assert.Contains(t, buf.String(), "fee charged")
		})
	}
}

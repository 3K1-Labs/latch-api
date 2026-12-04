package handler

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/latch/backend/internal/httpx"
	"github.com/latch/backend/internal/service"
	"github.com/latch/backend/internal/service/webapp"
)

// failGasless writes the response for a failure of latch-relayer-gasless,
// which submits sponsored transactions (wallet creation, setup rules,
// signer changes), and reports whether err was one. An outage or a
// submission still pending is a retryable 503 — a retry of the same request
// reuses its request id and is never paid for twice — and a sponsorship cap
// is a 429. Anything else is left to the caller's own mapping.
func failGasless(c *gin.Context, err error) bool {
	if failContractError(c, err) {
		return true
	}
	switch {
	case errors.Is(err, webapp.ErrSponsoredWalletMismatch):
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrValidation, webapp.ErrSponsoredWalletMismatch.Error())
	case errors.Is(err, webapp.ErrKeyMustPayOwnFees):
		slog.Warn("refused: session or allowance key asked Latch to pay", "path", c.FullPath(), "err", err)
		httpx.Fail(c, http.StatusForbidden, httpx.ErrKeyMustPayOwnFees, webapp.ErrKeyMustPayOwnFees.Error())
	case errors.Is(err, webapp.ErrInsufficientFeeBalance):
		slog.Warn("gasless forward: insufficient fee balance", "path", c.FullPath(), "err", err)
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrInsufficientFeeBalance, webapp.ErrInsufficientFeeBalance.Error())
	case errors.Is(err, webapp.ErrFeeQuoteStale):
		slog.Warn("gasless forward: fee quote stale", "path", c.FullPath(), "err", err)
		httpx.Fail(c, http.StatusConflict, httpx.ErrFeeQuoteStale, webapp.ErrFeeQuoteStale.Error())
	case errors.Is(err, webapp.ErrNoUsableRule):
		slog.Warn("no context rule lets this signer make the call", "path", c.FullPath(), "err", err)
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrNoUsableRule, webapp.ErrNoUsableRule.Error())
	case errors.Is(err, webapp.ErrFeeRuleNotFound):
		slog.Warn("gasless forward: fee rule not found", "path", c.FullPath(), "err", err)
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrFeeRuleNotFound, webapp.ErrFeeRuleNotFound.Error())
	case errors.Is(err, service.ErrGaslessTooManyFailures):
		slog.Warn("gasless forward failure limit", "path", c.FullPath(), "err", err)
		httpx.Fail(c, http.StatusTooManyRequests, httpx.ErrTooManyFailedTransactions, "too many recent transactions from this wallet failed, please try again later")
	case errors.Is(err, service.ErrGaslessLimited):
		slog.Warn("gasless sponsorship limit reached", "path", c.FullPath(), "err", err)
		httpx.Fail(c, http.StatusTooManyRequests, httpx.ErrRateLimited, "too many requests, please try again later")
	case errors.Is(err, service.ErrGaslessNotConfigured),
		errors.Is(err, service.ErrGaslessUnavailable),
		errors.Is(err, service.ErrGaslessPending):
		slog.Error("gasless service unavailable", "path", c.FullPath(), "err", err)
		httpx.Fail(c, http.StatusServiceUnavailable, httpx.ErrBadGateway, "transaction service is temporarily unavailable, please retry")
	default:
		return false
	}
	return true
}

// failContractError writes the response for a contract failure decoded from
// simulation (guide §13.2) and reports whether err was one.
func failContractError(c *gin.Context, err error) bool {
	var ce *webapp.ContractError
	if !errors.As(err, &ce) {
		return false
	}
	slog.Warn("contract refused the call", "path", c.FullPath(), "code", ce.Code, "err", err)
	switch {
	case errors.Is(ce, webapp.ErrRulesChanged):
		httpx.Fail(c, http.StatusConflict, httpx.ErrRulesChanged, webapp.ErrRulesChanged.Error())
	case errors.Is(ce, webapp.ErrRuleLimitReached):
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrRuleLimitReached, webapp.ErrRuleLimitReached.Error())
	case errors.Is(ce, webapp.ErrContextRuleNotFound):
		httpx.Fail(c, http.StatusNotFound, httpx.ErrContextRuleNotFound, webapp.ErrContextRuleNotFound.Error())
	case errors.Is(ce, webapp.ErrRuleExpiryInvalid):
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrRuleExpiryInvalid, webapp.ErrRuleExpiryInvalid.Error())
	case errors.Is(ce, webapp.ErrRuleExists):
		httpx.Fail(c, http.StatusConflict, httpx.ErrRuleExists, webapp.ErrRuleExists.Error())
	default:
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrValidation, ce.Error())
	}
	return true
}

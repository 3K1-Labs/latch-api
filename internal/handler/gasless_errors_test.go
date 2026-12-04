package handler

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/latch/backend/internal/service"
	"github.com/latch/backend/internal/service/webapp"
)

func TestFailGasless(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tests := []struct {
		name    string
		err     error
		handled bool
		status  int
	}{
		{"fee balance", fmt.Errorf("build: %w", webapp.ErrInsufficientFeeBalance), true, http.StatusBadRequest},
		{"stale quote", webapp.ErrFeeQuoteStale, true, http.StatusConflict},
		{"no fee rule", webapp.ErrFeeRuleNotFound, true, http.StatusBadRequest},
		{"no usable rule", fmt.Errorf("select context rule: %w", webapp.ErrNoUsableRule), true, http.StatusBadRequest},
		{"sponsored wallet mismatch", fmt.Errorf("submit: %w", webapp.ErrSponsoredWalletMismatch), true, http.StatusBadRequest},
		{"failure limit", service.ErrGaslessTooManyFailures, true, http.StatusTooManyRequests},
		{"limit", fmt.Errorf("submit: %w", service.ErrGaslessLimited), true, http.StatusTooManyRequests},
		{"not configured", service.ErrGaslessNotConfigured, true, http.StatusServiceUnavailable},
		{"unavailable", fmt.Errorf("submit: %w", service.ErrGaslessUnavailable), true, http.StatusServiceUnavailable},
		{"pending", fmt.Errorf("submit: %w", service.ErrGaslessPending), true, http.StatusServiceUnavailable},
		{"refused is left to the caller", service.ErrGaslessRefused, false, 0},
		{"failed on-chain is left to the caller", service.ErrGaslessFailed, false, 0},
		{"other errors are left to the caller", errors.New("boom"), false, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
			assert.Equal(t, tc.handled, failGasless(c, tc.err))
			if tc.handled {
				assert.Equal(t, tc.status, w.Code)
			}
		})
	}
}

func TestFailContractError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tests := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"RULES_CHANGED", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3002, Kind: webapp.ErrRulesChanged}), 409, "RULES_CHANGED"},
		{"RULE_LIMIT_REACHED", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3010, Kind: webapp.ErrRuleLimitReached}), 400, "RULE_LIMIT_REACHED"},
		{"CONTEXT_RULE_NOT_FOUND", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3000, Kind: webapp.ErrContextRuleNotFound}), 404, "CONTEXT_RULE_NOT_FOUND"},
		{"RULE_EXPIRY_INVALID", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3005, Kind: webapp.ErrRuleExpiryInvalid}), 400, "RULE_EXPIRY_INVALID"},
		{"RULE_EXISTS", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3007, Kind: webapp.ErrRuleExists}), 409, "RULE_EXISTS"},
		{"VALIDATION_ERROR", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3004, Kind: webapp.ErrInvalidRuleParams}), 400, "VALIDATION_ERROR"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
			require.True(t, failGasless(c, tc.err))
			assert.Equal(t, tc.status, w.Code)
			assert.Contains(t, w.Body.String(), tc.code)
		})
	}
	// A plain rule error (not decoded from a contract) is left to the caller.
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	assert.False(t, failGasless(c, webapp.ErrRuleExists))
}

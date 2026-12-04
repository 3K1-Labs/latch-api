package webapp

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
		code    string
	}{
		{"limit", fmt.Errorf("submit: %w", service.ErrGaslessLimited), true, http.StatusTooManyRequests, "sponsorship_limit_reached"},
		{"not configured", service.ErrGaslessNotConfigured, true, http.StatusServiceUnavailable, "service_unavailable"},
		{"unavailable", fmt.Errorf("submit: %w", service.ErrGaslessUnavailable), true, http.StatusServiceUnavailable, "service_unavailable"},
		{"pending", fmt.Errorf("submit: %w", service.ErrGaslessPending), true, http.StatusServiceUnavailable, "service_unavailable"},
		{"fee balance", fmt.Errorf("build: %w", webapp.ErrInsufficientFeeBalance), true, http.StatusBadRequest, "insufficient_fee_balance"},
		{"stale quote", fmt.Errorf("submit: %w", webapp.ErrFeeQuoteStale), true, http.StatusConflict, "fee_quote_stale"},
		{"no fee rule", webapp.ErrFeeRuleNotFound, true, http.StatusBadRequest, "fee_rule_not_found"},
		{"no usable rule", fmt.Errorf("select context rule: %w", webapp.ErrNoUsableRule), true, http.StatusBadRequest, "no_usable_rule"},
		{"sponsored wallet mismatch", fmt.Errorf("submit: %w", webapp.ErrSponsoredWalletMismatch), true, http.StatusBadRequest, "validation_error"},
		{"failure limit", fmt.Errorf("submit: %w", service.ErrGaslessTooManyFailures), true, http.StatusTooManyRequests, "too_many_failed_transactions"},
		{"refused is left to the caller", service.ErrGaslessRefused, false, 0, ""},
		{"failed on-chain is left to the caller", service.ErrGaslessFailed, false, 0, ""},
		{"other errors are left to the caller", errors.New("boom"), false, 0, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
			assert.Equal(t, tc.handled, failGasless(c, tc.err))
			if tc.handled {
				assert.Equal(t, tc.status, w.Code)
				assert.Contains(t, w.Body.String(), `"`+tc.code+`"`)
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
		{"rules_changed", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3002, Kind: webapp.ErrRulesChanged}), 409, "rules_changed"},
		{"rule_limit_reached", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3010, Kind: webapp.ErrRuleLimitReached}), 400, "rule_limit_reached"},
		{"context_rule_not_found", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3000, Kind: webapp.ErrContextRuleNotFound}), 404, "context_rule_not_found"},
		{"rule_expiry_invalid", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3005, Kind: webapp.ErrRuleExpiryInvalid}), 400, "rule_expiry_invalid"},
		{"rule_exists", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3007, Kind: webapp.ErrRuleExists}), 409, "rule_exists"},
		{"validation_error", fmt.Errorf("auth validation failed: %w", &webapp.ContractError{Code: 3004, Kind: webapp.ErrInvalidRuleParams}), 400, "validation_error"},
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

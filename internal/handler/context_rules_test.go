package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/latch/backend/internal/config"
	"github.com/latch/backend/internal/service"
	"github.com/latch/backend/internal/service/webapp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubRuleAdmin struct {
	err      error
	result   webapp.RuleBuildResult
	confirm  webapp.ConfirmRuleResult
	rules    []webapp.RuleView
	session  webapp.CreateSessionInput
	allow    webapp.CreateAllowanceInput
	update   webapp.UpdateAllowanceInput
	change   webapp.RuleChangeInput
	called   string
	catalogN int
	// ownerErr answers RequireOwner; gotOwner records what it was asked.
	ownerErr error
	gotOwner [3]string
}

func (s *stubRuleAdmin) RequireOwner(_ context.Context, userID, scope, account string) error {
	s.gotOwner = [3]string{userID, scope, account}
	return s.ownerErr
}

func (s *stubRuleAdmin) ListRules(context.Context, string) ([]webapp.RuleView, error) {
	s.called = "list"
	return s.rules, s.err
}
func (s *stubRuleAdmin) CreateSession(_ context.Context, in webapp.CreateSessionInput) (webapp.RuleBuildResult, error) {
	s.called, s.session = "session", in
	return s.result, s.err
}
func (s *stubRuleAdmin) CreateAllowance(_ context.Context, in webapp.CreateAllowanceInput, c []webapp.CatalogAsset) (webapp.RuleBuildResult, error) {
	s.called, s.allow, s.catalogN = "allowance", in, len(c)
	return s.result, s.err
}
func (s *stubRuleAdmin) UpdateAllowanceLimit(_ context.Context, in webapp.UpdateAllowanceInput, c []webapp.CatalogAsset) (webapp.RuleBuildResult, error) {
	s.called, s.update, s.catalogN = "update", in, len(c)
	return s.result, s.err
}
func (s *stubRuleAdmin) RevokeRule(_ context.Context, in webapp.RuleChangeInput) (webapp.RuleBuildResult, error) {
	s.called, s.change = "revoke", in
	return s.result, s.err
}
func (s *stubRuleAdmin) ExtendRule(_ context.Context, in webapp.RuleChangeInput) (webapp.RuleBuildResult, error) {
	s.called, s.change = "extend", in
	return s.result, s.err
}
func (s *stubRuleAdmin) ConfirmRuleChange(context.Context, string, string) (webapp.ConfirmRuleResult, error) {
	s.called = "confirm"
	return s.confirm, s.err
}

type recordingAudit struct{ actions []string }

func (r *recordingAudit) Log(_ context.Context, _, action, _, _ string, _ map[string]any) {
	r.actions = append(r.actions, action)
}

func contextRulesRouter(svc *stubRuleAdmin, cfg *config.Config, audit auditService) *gin.Engine {
	h := NewContextRulesHandler(svc, cfg, audit)
	r := gin.New()
	r.GET("/rules", h.ListRules)
	r.POST("/rules/confirm", h.ConfirmRuleChange)
	r.POST("/sessions", h.CreateSession)
	r.POST("/sessions/:rule_id/extend", h.ExtendSession)
	r.DELETE("/sessions/:rule_id", h.RevokeSession)
	r.POST("/allowances", h.CreateAllowance)
	r.PUT("/allowances/:rule_id", h.UpdateAllowance)
	r.POST("/allowances/:rule_id/extend", h.ExtendAllowance)
	r.DELETE("/allowances/:rule_id", h.RevokeAllowance)
	return r
}

func serveRule(t *testing.T, r *gin.Engine, method, path string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if body != nil {
		req = httptest.NewRequest(method, path, postJSONBody(body))
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, withUserID(req, "uid"))
	return w
}

var adminV1 = map[string]any{"signer_type": "passkey", "key_data_hex": "aabb"}

func withAdmin(m map[string]any) map[string]any {
	out := map[string]any{"smart_account_address": testContractAddr}
	for k, v := range adminV1 {
		out[k] = v
	}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestContextRulesHandler_Builds(t *testing.T) {
	validUntil := uint32(2000)
	built := webapp.RuleBuildResult{BuildAuthTransactionResult: webapp.BuildAuthTransactionResult{TxXdr: "AAAA", AuthDigestHex: "ff"}, RuleValidUntil: &validUntil}

	tests := []struct {
		name, method, path string
		body               map[string]any
		check              func(t *testing.T, s *stubRuleAdmin)
	}{
		{"session", http.MethodPost, "/sessions", withAdmin(map[string]any{
			"target_contract": testContractAddr, "session_public_key_hex": "11", "allowed_fns": []string{"play"}, "duration_seconds": 3600,
		}), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, "session", s.called)
			assert.Equal(t, time.Hour, s.session.Duration)
			assert.Equal(t, []string{"play"}, s.session.AllowedFns)
			assert.Equal(t, webapp.AdminSigner{Type: "passkey", KeyDataHex: "aabb"}, s.session.Signer)
		}},
		{"allowance", http.MethodPost, "/allowances", withAdmin(map[string]any{
			"asset_id": "USDC", "spender_public_key_hex": "11", "limit": "5", "period": "week", "duration_seconds": 60,
		}), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, "allowance", s.called)
			assert.Equal(t, "week", s.allow.Period)
		}},
		{"allowance limit", http.MethodPut, "/allowances/4", withAdmin(map[string]any{"limit": "9"}), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, webapp.UpdateAllowanceInput{SmartAccountAddress: testContractAddr, Signer: webapp.AdminSigner{Type: "passkey", KeyDataHex: "aabb"}, RuleID: 4, Limit: "9"}, s.update)
		}},
		{"revoke session", http.MethodDelete, "/sessions/3", withAdmin(nil), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, "revoke", s.called)
			assert.Equal(t, webapp.RuleKindSession, s.change.Kind)
			assert.Equal(t, uint32(3), s.change.RuleID)
		}},
		{"revoke allowance", http.MethodDelete, "/allowances/2", withAdmin(nil), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, webapp.RuleKindAllowance, s.change.Kind)
		}},
		{"extend session", http.MethodPost, "/sessions/3/extend", withAdmin(map[string]any{"duration_seconds": 120}), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, "extend", s.called)
			assert.Equal(t, 2*time.Minute, s.change.Duration)
			assert.Equal(t, webapp.RuleKindSession, s.change.Kind)
		}},
		{"extend allowance", http.MethodPost, "/allowances/2/extend", withAdmin(map[string]any{"duration_seconds": 120}), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, webapp.RuleKindAllowance, s.change.Kind)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := &stubRuleAdmin{result: built}
			w := serveRule(t, contextRulesRouter(svc, &config.Config{}, &stubAudit{}), tc.method, tc.path, tc.body)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var resp struct {
				Data map[string]any `json:"data"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Equal(t, "AAAA", resp.Data["tx_xdr"])
			assert.Equal(t, false, resp.Data["already_configured"])
			assert.EqualValues(t, 2000, resp.Data["rule_valid_until"])
			tc.check(t, svc)
		})
	}

	t.Run("already configured", func(t *testing.T) {
		svc := &stubRuleAdmin{result: webapp.RuleBuildResult{AlreadyConfigured: true, RuleID: 6}}
		w := serveRule(t, contextRulesRouter(svc, &config.Config{}, &stubAudit{}), http.MethodDelete, "/sessions/6", withAdmin(nil))
		require.Equal(t, http.StatusOK, w.Code)
		assert.JSONEq(t, `{"data":{"already_configured":true,"rule_id":6,"rule_valid_until":null,"expiry_differs":false}}`, w.Body.String())
	})
}

func TestContextRulesHandler_RequestErrors(t *testing.T) {
	tests := []struct {
		name, method, path string
		body               map[string]any
		cfg                *config.Config
	}{
		{"missing body", http.MethodPost, "/sessions", nil, nil},
		{"zero duration", http.MethodPost, "/sessions", withAdmin(map[string]any{"target_contract": "C", "session_public_key_hex": "1", "allowed_fns": []string{"a"}, "duration_seconds": 0}), nil},
		{"bad network", http.MethodPost, "/rules/confirm", map[string]any{"smart_account_address": testContractAddr, "tx_hash": "h", "network": "devnet"}, nil},
		{"bad rule id", http.MethodDelete, "/sessions/x", withAdmin(nil), nil},
		{"bad rule id on update", http.MethodPut, "/allowances/-1", withAdmin(map[string]any{"limit": "1"}), nil},
		{"bad rule id on extend", http.MethodPost, "/allowances/x/extend", withAdmin(map[string]any{"duration_seconds": 1}), nil},
		{"update without limit", http.MethodPut, "/allowances/1", withAdmin(nil), nil},
		{"extend without duration", http.MethodPost, "/sessions/1/extend", withAdmin(nil), nil},
		{"revoke without signer", http.MethodDelete, "/sessions/1", map[string]any{"smart_account_address": testContractAddr}, nil},
		{"list without account", http.MethodGet, "/rules", nil, nil},
		{"list bad network", http.MethodGet, "/rules?smart_account_address=" + testContractAddr + "&network=devnet", nil, nil},
		{"allowance without asset", http.MethodPost, "/allowances", withAdmin(nil), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := &stubRuleAdmin{}
			w := serveRule(t, contextRulesRouter(svc, &config.Config{}, &stubAudit{}), tc.method, tc.path, tc.body)
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.Empty(t, svc.called)
		})
	}

	t.Run("bad asset catalog", func(t *testing.T) {
		cfg := &config.Config{WebAppAssetAllowlistJSON: "{"}
		for _, req := range []struct {
			method, path string
			body         map[string]any
		}{
			{http.MethodPost, "/allowances", withAdmin(map[string]any{"asset_id": "USDC", "spender_public_key_hex": "1", "limit": "1", "period": "day", "duration_seconds": 1})},
			{http.MethodPut, "/allowances/1", withAdmin(map[string]any{"limit": "1"})},
		} {
			svc := &stubRuleAdmin{}
			w := serveRule(t, contextRulesRouter(svc, cfg, &stubAudit{}), req.method, req.path, req.body)
			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.Empty(t, svc.called)
		}
	})
}

func TestContextRulesHandler_ServiceErrors(t *testing.T) {
	tests := []struct {
		err      error
		status   int
		wantCode string
	}{
		{fmt.Errorf("%w: limit", webapp.ErrInvalidRuleParams), http.StatusBadRequest, "VALIDATION_ERROR"},
		{webapp.ErrChainCallNotSuccessful, http.StatusBadRequest, "VALIDATION_ERROR"},
		{webapp.ErrChainCallMismatch, http.StatusBadRequest, "VALIDATION_ERROR"},
		{fmt.Errorf("%w: session", webapp.ErrPolicyNotAvailable), http.StatusServiceUnavailable, "POLICY_NOT_AVAILABLE"},
		{webapp.ErrNoUsableAdminRule, http.StatusBadRequest, "NO_USABLE_RULE"},
		{webapp.ErrContextRuleNotFound, http.StatusNotFound, "CONTEXT_RULE_NOT_FOUND"},
		{webapp.ErrRuleNotManageable, http.StatusBadRequest, "RULE_NOT_MANAGEABLE"},
		{webapp.ErrTargetNotAllowed, http.StatusBadRequest, "TARGET_NOT_ALLOWED"},
		{webapp.ErrRuleExpiryInvalid, http.StatusBadRequest, "RULE_EXPIRY_INVALID"},
		{webapp.ErrRuleExists, http.StatusConflict, "RULE_EXISTS"},
		{webapp.ErrKeyMustPayOwnFees, http.StatusForbidden, "KEY_MUST_PAY_OWN_FEES"},
		{webapp.ErrUnknownAccount, http.StatusNotFound, "NOT_FOUND"},
		{webapp.ErrRuleChangePending, http.StatusConflict, "RULE_CHANGE_PENDING"},
		{fmt.Errorf("simulation failed: %w", &webapp.ContractError{Code: 3002, Kind: webapp.ErrRulesChanged}), http.StatusConflict, "RULES_CHANGED"},
		{fmt.Errorf("simulation failed: %w", &webapp.ContractError{Code: 3011, Kind: webapp.ErrRuleLimitReached}), http.StatusBadRequest, "RULE_LIMIT_REACHED"},
		{fmt.Errorf("%w: db", webapp.ErrRuleIndexFailed), http.StatusInternalServerError, "RULE_INDEX_FAILED"},
		{service.ErrGaslessUnavailable, http.StatusServiceUnavailable, "BAD_GATEWAY"},
		{errors.New("boom"), http.StatusInternalServerError, "INTERNAL_ERROR"},
	}
	for _, tc := range tests {
		t.Run(tc.wantCode+"/"+tc.err.Error(), func(t *testing.T) {
			svc := &stubRuleAdmin{err: tc.err}
			w := serveRule(t, contextRulesRouter(svc, &config.Config{}, &stubAudit{}), http.MethodPost, "/rules/confirm",
				map[string]any{"smart_account_address": testContractAddr, "tx_hash": "h"})
			assert.Equal(t, tc.status, w.Code)
			assert.Contains(t, w.Body.String(), `"code":"`+tc.wantCode+`"`)
		})
	}

	t.Run("every route maps service errors", func(t *testing.T) {
		svc := &stubRuleAdmin{err: webapp.ErrRuleExists}
		r := contextRulesRouter(svc, &config.Config{}, &stubAudit{})
		for _, req := range []struct {
			method, path string
			body         map[string]any
		}{
			{http.MethodGet, "/rules?smart_account_address=" + testContractAddr, nil},
			{http.MethodPost, "/sessions", withAdmin(map[string]any{"target_contract": "C", "session_public_key_hex": "1", "allowed_fns": []string{"a"}, "duration_seconds": 1})},
			{http.MethodPost, "/allowances", withAdmin(map[string]any{"asset_id": "USDC", "spender_public_key_hex": "1", "limit": "1", "period": "day", "duration_seconds": 1})},
			{http.MethodPut, "/allowances/1", withAdmin(map[string]any{"limit": "1"})},
			{http.MethodDelete, "/sessions/1", withAdmin(nil)},
			{http.MethodPost, "/sessions/1/extend", withAdmin(map[string]any{"duration_seconds": 1})},
		} {
			w := serveRule(t, r, req.method, req.path, req.body)
			assert.Equal(t, http.StatusConflict, w.Code, req.path)
		}
	})
}

func TestContextRulesHandler_ConfirmAudits(t *testing.T) {
	audit := &recordingAudit{}
	svc := &stubRuleAdmin{confirm: webapp.ConfirmRuleResult{Function: "set_spending_limit", RuleID: 2}}
	w := serveRule(t, contextRulesRouter(svc, &config.Config{}, audit), http.MethodPost, "/rules/confirm",
		map[string]any{"smart_account_address": testContractAddr, "tx_hash": "h"})
	require.Equal(t, http.StatusOK, w.Code)
	assert.JSONEq(t, `{"data":{"confirmed":true,"function":"set_spending_limit","rule_id":2}}`, w.Body.String())
	assert.Equal(t, []string{string(service.ActionSpendingLimitUpdated)}, audit.actions)
}

func TestContextRulesHandler_ListRules(t *testing.T) {
	threshold := uint32(2)
	expires := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	vu := uint32(900)
	svc := &stubRuleAdmin{rules: []webapp.RuleView{{
		RuleID: 2, Name: "allowance", Purpose: "allowance", ScopeKind: "call_contract", ScopeTarget: testContractAddr,
		ValidUntil: &vu, ExpiresAtEstimate: &expires, Expired: true,
		Policies: []webapp.PolicyView{
			{Threshold: &threshold},
			{AllowedFns: []string{"play"}},
			{SpendingLimit: &webapp.SpendingLimitView{Limit: "100", PeriodLedgers: 17280, SpentInWindow: "30"}},
		},
	}}}
	w := serveRule(t, contextRulesRouter(svc, &config.Config{}, &stubAudit{}), http.MethodGet, "/rules?smart_account_address="+testContractAddr, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp struct {
		Data struct {
			Rules []map[string]any `json:"rules"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Len(t, resp.Data.Rules, 1)
	rule := resp.Data.Rules[0]
	assert.EqualValues(t, 2, rule["rule_id"])
	assert.EqualValues(t, 900, rule["valid_until_ledger"])
	assert.Equal(t, true, rule["expired"])
	policies := rule["policies"].([]any)
	assert.EqualValues(t, 2, policies[0].(map[string]any)["threshold"])
	assert.Equal(t, []any{"play"}, policies[1].(map[string]any)["allowed_fns"])
	assert.Equal(t, map[string]any{"limit_raw": "100", "period_ledgers": float64(17280), "spent_in_window_raw": "30"}, policies[2].(map[string]any)["spending_limit"])
}

// F3: every route checks the caller owns the account before doing anything.
func TestContextRulesHandler_RequiresOwner(t *testing.T) {
	routes := []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodGet, "/rules?smart_account_address=" + testContractAddr, nil},
		{http.MethodPost, "/sessions", withAdmin(map[string]any{"target_contract": "C", "session_public_key_hex": "1", "allowed_fns": []string{"a"}, "duration_seconds": 1})},
		{http.MethodPost, "/sessions/1/extend", withAdmin(map[string]any{"duration_seconds": 1})},
		{http.MethodDelete, "/sessions/1", withAdmin(nil)},
		{http.MethodPost, "/allowances", withAdmin(map[string]any{"asset_id": "USDC", "spender_public_key_hex": "1", "limit": "1", "period": "day", "duration_seconds": 1})},
		{http.MethodPut, "/allowances/1", withAdmin(map[string]any{"limit": "1"})},
		{http.MethodPost, "/allowances/1/extend", withAdmin(map[string]any{"duration_seconds": 1})},
		{http.MethodDelete, "/allowances/1", withAdmin(nil)},
		{http.MethodPost, "/rules/confirm", map[string]any{"smart_account_address": testContractAddr, "tx_hash": "h"}},
	}
	cases := []struct {
		name   string
		err    error
		status int
	}{
		{"someone else's account", webapp.ErrNotAccountOwner, http.StatusNotFound},
		{"ownership check fails", errors.New("db down"), http.StatusInternalServerError},
		{"owner", nil, http.StatusOK},
	}
	for _, tc := range cases {
		for _, rt := range routes {
			t.Run(tc.name+" "+rt.method+" "+rt.path, func(t *testing.T) {
				svc := &stubRuleAdmin{ownerErr: tc.err, confirm: webapp.ConfirmRuleResult{Function: "add_context_rule"}}
				w := serveRule(t, contextRulesRouter(svc, &config.Config{}, &recordingAudit{}), rt.method, rt.path, rt.body)
				require.Equal(t, tc.status, w.Code, w.Body.String())
				assert.Equal(t, [3]string{"uid", "", testContractAddr}, svc.gotOwner)
				if tc.err != nil {
					assert.Empty(t, svc.called, "nothing is read or built for a stranger")
				}
			})
		}
	}
}

// F12: confirm records the specific session/allowance action.
func TestContextRulesHandler_ConfirmAuditAction(t *testing.T) {
	tests := []struct {
		res  webapp.ConfirmRuleResult
		want service.AuditAction
	}{
		{webapp.ConfirmRuleResult{Function: "add_context_rule", Purpose: "session"}, service.ActionSessionCreated},
		{webapp.ConfirmRuleResult{Function: "remove_context_rule", Purpose: "session"}, service.ActionSessionRevoked},
		{webapp.ConfirmRuleResult{Function: "add_context_rule", Purpose: "allowance"}, service.ActionAllowanceCreated},
		{webapp.ConfirmRuleResult{Function: "remove_context_rule", Purpose: "allowance"}, service.ActionAllowanceRevoked},
		{webapp.ConfirmRuleResult{Function: "upgrade"}, service.ActionContextRuleChanged},
	}
	for _, tc := range tests {
		t.Run(string(tc.want), func(t *testing.T) {
			audit := &recordingAudit{}
			w := serveRule(t, contextRulesRouter(&stubRuleAdmin{confirm: tc.res}, &config.Config{}, audit), http.MethodPost, "/rules/confirm",
				map[string]any{"smart_account_address": testContractAddr, "tx_hash": "h"})
			require.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, []string{string(tc.want)}, audit.actions)
		})
	}
}

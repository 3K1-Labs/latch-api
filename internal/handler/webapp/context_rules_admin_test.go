package webapp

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
	"github.com/latch/backend/internal/service/webapp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const ruleTestAccount = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type stubRuleAdmin struct {
	err     error
	result  webapp.RuleBuildResult
	confirm webapp.ConfirmRuleResult
	rules   []webapp.RuleView
	session webapp.CreateSessionInput
	allow   webapp.CreateAllowanceInput
	update  webapp.UpdateAllowanceInput
	change  webapp.RuleChangeInput
	called  string
}

func (s *stubRuleAdmin) ListRules(context.Context, string) ([]webapp.RuleView, error) {
	s.called = "list"
	return s.rules, s.err
}
func (s *stubRuleAdmin) CreateSession(_ context.Context, in webapp.CreateSessionInput) (webapp.RuleBuildResult, error) {
	s.called, s.session = "session", in
	return s.result, s.err
}
func (s *stubRuleAdmin) CreateAllowance(_ context.Context, in webapp.CreateAllowanceInput, _ []webapp.CatalogAsset) (webapp.RuleBuildResult, error) {
	s.called, s.allow = "allowance", in
	return s.result, s.err
}
func (s *stubRuleAdmin) UpdateAllowanceLimit(_ context.Context, in webapp.UpdateAllowanceInput, _ []webapp.CatalogAsset) (webapp.RuleBuildResult, error) {
	s.called, s.update = "update", in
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

type recordingRuleAudit struct{ actions []string }

func (r *recordingRuleAudit) Log(_ context.Context, _, action, _, _ string, _ map[string]any) {
	r.actions = append(r.actions, action)
}

func rulesAdminRouter(svc *stubRuleAdmin, cfg *config.Config, audit auditService) *gin.Engine {
	h := NewContextRulesAdminHandler(svc, cfg, audit)
	r := gin.New()
	r.GET("/rules", h.ListRules)
	r.POST("/rules/confirm", h.ConfirmRuleChange)
	r.POST("/sessions", h.CreateSession)
	r.POST("/sessions/:ruleId/extend", h.ExtendSession)
	r.DELETE("/sessions/:ruleId", h.RevokeSession)
	r.POST("/allowances", h.CreateAllowance)
	r.PUT("/allowances/:ruleId", h.UpdateAllowance)
	r.POST("/allowances/:ruleId/extend", h.ExtendAllowance)
	r.DELETE("/allowances/:ruleId", h.RevokeAllowance)
	return r
}

func serveRuleAdmin(t *testing.T, r *gin.Engine, method, path string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if body != nil {
		req = httptest.NewRequest(method, path, postJSONBody(body))
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func adminBody(m map[string]any) map[string]any {
	out := map[string]any{"smartAccountAddress": ruleTestAccount, "signerType": "delegated", "gAddress": "GA5W"}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestContextRulesAdmin_Builds(t *testing.T) {
	validUntil := uint32(2000)
	built := webapp.RuleBuildResult{BuildAuthTransactionResult: webapp.BuildAuthTransactionResult{TxXdr: "AAAA", SubmitMethod: "delegated"}, RuleValidUntil: &validUntil}
	tests := []struct {
		name, method, path string
		body               map[string]any
		check              func(t *testing.T, s *stubRuleAdmin)
	}{
		{"session", http.MethodPost, "/sessions", adminBody(map[string]any{
			"targetContract": ruleTestAccount, "sessionPublicKeyHex": "11", "allowedFns": []string{"play"}, "durationSeconds": 3600,
		}), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, time.Hour, s.session.Duration)
			assert.Equal(t, webapp.AdminSigner{Type: "delegated", GAddress: "GA5W"}, s.session.Signer)
		}},
		{"allowance", http.MethodPost, "/allowances", adminBody(map[string]any{
			"assetId": "USDC", "spenderPublicKeyHex": "11", "limit": "5", "period": "day", "durationSeconds": 60,
		}), func(t *testing.T, s *stubRuleAdmin) { assert.Equal(t, "USDC", s.allow.AssetID) }},
		{"allowance limit", http.MethodPut, "/allowances/4", adminBody(map[string]any{"limit": "9"}), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, uint32(4), s.update.RuleID)
		}},
		{"revoke session", http.MethodDelete, "/sessions/3", adminBody(nil), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, webapp.RuleKindSession, s.change.Kind)
		}},
		{"revoke allowance", http.MethodDelete, "/allowances/2", adminBody(nil), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, webapp.RuleKindAllowance, s.change.Kind)
		}},
		{"extend session", http.MethodPost, "/sessions/3/extend", adminBody(map[string]any{"durationSeconds": 60}), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, "extend", s.called)
			assert.Equal(t, webapp.RuleKindSession, s.change.Kind)
		}},
		{"extend allowance", http.MethodPost, "/allowances/2/extend", adminBody(map[string]any{"durationSeconds": 60}), func(t *testing.T, s *stubRuleAdmin) {
			assert.Equal(t, webapp.RuleKindAllowance, s.change.Kind)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := &stubRuleAdmin{result: built}
			w := serveRuleAdmin(t, rulesAdminRouter(svc, &config.Config{}, &stubAudit{}), tc.method, tc.path, tc.body)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var resp map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Equal(t, "AAAA", resp["txXdr"])
			assert.Equal(t, "delegated", resp["submitMethod"])
			assert.EqualValues(t, 2000, resp["ruleValidUntil"])
			tc.check(t, svc)
		})
	}

	t.Run("already configured", func(t *testing.T) {
		svc := &stubRuleAdmin{result: webapp.RuleBuildResult{AlreadyConfigured: true, RuleID: 6}}
		w := serveRuleAdmin(t, rulesAdminRouter(svc, &config.Config{}, &stubAudit{}), http.MethodDelete, "/sessions/6", adminBody(nil))
		require.Equal(t, http.StatusOK, w.Code)
		assert.JSONEq(t, `{"alreadyConfigured":true,"ruleId":6,"ruleValidUntil":null}`, w.Body.String())
	})
}

func TestContextRulesAdmin_RequestErrors(t *testing.T) {
	tests := []struct {
		name, method, path string
		body               map[string]any
	}{
		{"missing body", http.MethodPost, "/sessions", nil},
		{"bad network", http.MethodPost, "/rules/confirm", map[string]any{"smartAccountAddress": ruleTestAccount, "txHash": "h", "network": "devnet"}},
		{"bad rule id", http.MethodDelete, "/sessions/x", adminBody(nil)},
		{"bad rule id on update", http.MethodPut, "/allowances/x", adminBody(map[string]any{"limit": "1"})},
		{"bad rule id on extend", http.MethodPost, "/sessions/x/extend", adminBody(map[string]any{"durationSeconds": 1})},
		{"update without limit", http.MethodPut, "/allowances/1", adminBody(nil)},
		{"extend without duration", http.MethodPost, "/allowances/1/extend", adminBody(nil)},
		{"revoke without signer", http.MethodDelete, "/allowances/1", map[string]any{"smartAccountAddress": ruleTestAccount}},
		{"allowance without asset", http.MethodPost, "/allowances", adminBody(nil)},
		{"list without account", http.MethodGet, "/rules", nil},
		{"list bad network", http.MethodGet, "/rules?smartAccountAddress=" + ruleTestAccount + "&network=devnet", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := &stubRuleAdmin{}
			w := serveRuleAdmin(t, rulesAdminRouter(svc, &config.Config{}, &stubAudit{}), tc.method, tc.path, tc.body)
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
			{http.MethodPost, "/allowances", adminBody(map[string]any{"assetId": "USDC", "spenderPublicKeyHex": "1", "limit": "1", "period": "day", "durationSeconds": 1})},
			{http.MethodPut, "/allowances/1", adminBody(map[string]any{"limit": "1"})},
		} {
			svc := &stubRuleAdmin{}
			w := serveRuleAdmin(t, rulesAdminRouter(svc, cfg, &stubAudit{}), req.method, req.path, req.body)
			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.Empty(t, svc.called)
		}
	})
}

func TestContextRulesAdmin_ServiceErrors(t *testing.T) {
	tests := []struct {
		err    error
		status int
		code   string
	}{
		{fmt.Errorf("%w: limit", webapp.ErrInvalidRuleParams), http.StatusBadRequest, "validation_error"},
		{webapp.ErrChainCallNotSuccessful, http.StatusBadRequest, "validation_error"},
		{webapp.ErrChainCallMismatch, http.StatusBadRequest, "validation_error"},
		{fmt.Errorf("%w: session", webapp.ErrPolicyNotAvailable), http.StatusServiceUnavailable, "policy_not_available"},
		{webapp.ErrNoUsableAdminRule, http.StatusBadRequest, "no_usable_rule"},
		{webapp.ErrContextRuleNotFound, http.StatusNotFound, "context_rule_not_found"},
		{webapp.ErrRuleNotManageable, http.StatusBadRequest, "rule_not_manageable"},
		{webapp.ErrTargetNotAllowed, http.StatusBadRequest, "target_not_allowed"},
		{webapp.ErrRuleExpiryInvalid, http.StatusBadRequest, "rule_expiry_invalid"},
		{webapp.ErrRuleExists, http.StatusConflict, "rule_exists"},
		{fmt.Errorf("%w: db", webapp.ErrRuleIndexFailed), http.StatusInternalServerError, "rule_index_failed"},
		{webapp.ErrKeyMustPayOwnFees, http.StatusForbidden, "key_must_pay_own_fees"},
		{errors.New("boom"), http.StatusInternalServerError, "internal_error"},
	}
	for _, tc := range tests {
		t.Run(tc.code+"/"+tc.err.Error(), func(t *testing.T) {
			svc := &stubRuleAdmin{err: tc.err}
			w := serveRuleAdmin(t, rulesAdminRouter(svc, &config.Config{}, &stubAudit{}), http.MethodPost, "/rules/confirm",
				map[string]any{"smartAccountAddress": ruleTestAccount, "txHash": "h"})
			assert.Equal(t, tc.status, w.Code)
			assert.Contains(t, w.Body.String(), tc.code)
		})
	}

	t.Run("every route maps service errors", func(t *testing.T) {
		svc := &stubRuleAdmin{err: webapp.ErrRuleExists}
		r := rulesAdminRouter(svc, &config.Config{}, &stubAudit{})
		for _, req := range []struct {
			method, path string
			body         map[string]any
		}{
			{http.MethodGet, "/rules?smartAccountAddress=" + ruleTestAccount, nil},
			{http.MethodPost, "/sessions", adminBody(map[string]any{"targetContract": "C", "sessionPublicKeyHex": "1", "allowedFns": []string{"a"}, "durationSeconds": 1})},
			{http.MethodPost, "/allowances", adminBody(map[string]any{"assetId": "USDC", "spenderPublicKeyHex": "1", "limit": "1", "period": "day", "durationSeconds": 1})},
			{http.MethodPut, "/allowances/1", adminBody(map[string]any{"limit": "1"})},
			{http.MethodDelete, "/sessions/1", adminBody(nil)},
			{http.MethodPost, "/sessions/1/extend", adminBody(map[string]any{"durationSeconds": 1})},
		} {
			w := serveRuleAdmin(t, r, req.method, req.path, req.body)
			assert.Equal(t, http.StatusConflict, w.Code, req.path)
		}
	})
}

func TestContextRulesAdmin_ConfirmAudits(t *testing.T) {
	audit := &recordingRuleAudit{}
	svc := &stubRuleAdmin{confirm: webapp.ConfirmRuleResult{Function: "remove_context_rule", RuleID: 3}}
	w := serveRuleAdmin(t, rulesAdminRouter(svc, &config.Config{}, audit), http.MethodPost, "/rules/confirm",
		map[string]any{"smartAccountAddress": ruleTestAccount, "txHash": "h"})
	require.Equal(t, http.StatusOK, w.Code)
	assert.JSONEq(t, `{"confirmed":true,"function":"remove_context_rule","ruleId":3}`, w.Body.String())
	assert.Equal(t, []string{string(webapp.ActionContextRuleRemoved)}, audit.actions)
}

func TestContextRulesAdmin_ListRules(t *testing.T) {
	threshold := uint32(2)
	svc := &stubRuleAdmin{rules: []webapp.RuleView{{
		RuleID: 0, Name: "default", Purpose: "admin", ScopeKind: "default",
		Policies: []webapp.PolicyView{
			{Threshold: &threshold},
			{AllowedFns: []string{"play"}},
			{SpendingLimit: &webapp.SpendingLimitView{Limit: "100", PeriodLedgers: 17280, SpentInWindow: "30"}},
		},
	}}}
	w := serveRuleAdmin(t, rulesAdminRouter(svc, &config.Config{}, &stubAudit{}), http.MethodGet, "/rules?smartAccountAddress="+ruleTestAccount, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp struct {
		Rules []map[string]any `json:"rules"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Len(t, resp.Rules, 1)
	policies := resp.Rules[0]["policies"].([]any)
	assert.EqualValues(t, 2, policies[0].(map[string]any)["threshold"])
	assert.Equal(t, []any{"play"}, policies[1].(map[string]any)["allowedFns"])
	assert.Equal(t, map[string]any{"limitRaw": "100", "periodLedgers": float64(17280), "spentInWindowRaw": "30"}, policies[2].(map[string]any)["spendingLimit"])
	assert.Nil(t, resp.Rules[0]["validUntilLedger"])
}

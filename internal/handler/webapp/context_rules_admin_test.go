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
	// knownErr answers RequireKnownAccount.
	knownErr error
}

func (s *stubRuleAdmin) RequireKnownAccount(context.Context, string) error { return s.knownErr }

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
	return rulesAdminRouterAuth(svc, cfg, audit, &stubSessionIssuer{}, &stubAccountSigner{callerOwns: true}, &stubWebauthn{})
}

func rulesAdminRouterAuth(svc *stubRuleAdmin, cfg *config.Config, audit auditService, sessions sessionService, signers accountSignerService, keys credentialKeyReader) *gin.Engine {
	h := NewContextRulesAdminHandler(svc, cfg, audit, sessions, signers, keys)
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
		assert.JSONEq(t, `{"alreadyConfigured":true,"ruleId":6,"ruleValidUntil":null,"expiryDiffers":false}`, w.Body.String())
	})

	t.Run("already configured, expiry differs", func(t *testing.T) {
		vu := uint32(900)
		svc := &stubRuleAdmin{result: webapp.RuleBuildResult{AlreadyConfigured: true, RuleID: 6, RuleValidUntil: &vu, ExpiryDiffers: true}}
		w := serveRuleAdmin(t, rulesAdminRouter(svc, &config.Config{}, &stubAudit{}), http.MethodDelete, "/sessions/6", adminBody(nil))
		require.Equal(t, http.StatusOK, w.Code)
		assert.JSONEq(t, `{"alreadyConfigured":true,"ruleId":6,"ruleValidUntil":900,"expiryDiffers":true}`, w.Body.String())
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
		{webapp.ErrUnknownAccount, http.StatusNotFound, "unknown_account"},
		{webapp.ErrRuleChangePending, http.StatusConflict, "rule_change_pending"},
		{fmt.Errorf("simulation failed: %w", &webapp.ContractError{Code: 3002, Kind: webapp.ErrRulesChanged}), http.StatusConflict, "rules_changed"},
		{fmt.Errorf("simulation failed: %w", &webapp.ContractError{Code: 3011, Kind: webapp.ErrRuleLimitReached}), http.StatusBadRequest, "rule_limit_reached"},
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

// F3: every route checks who is asking before it reads or builds anything.
func TestContextRulesAdmin_CallerAuthorization(t *testing.T) {
	const cred, key = "cred-1", "04aabb"
	passkey := func(m map[string]any) map[string]any {
		out := map[string]any{"smartAccountAddress": ruleTestAccount, "signerType": "passkey", "keyDataHex": key, "callerCredentialId": cred}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	routes := []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodGet, "/rules?smartAccountAddress=" + ruleTestAccount + "&callerCredentialId=" + cred, nil},
		{http.MethodPost, "/sessions", passkey(map[string]any{"targetContract": "C", "sessionPublicKeyHex": "1", "allowedFns": []string{"a"}, "durationSeconds": 1})},
		{http.MethodPost, "/sessions/1/extend", passkey(map[string]any{"durationSeconds": 1})},
		{http.MethodDelete, "/sessions/1", passkey(nil)},
		{http.MethodPost, "/allowances", passkey(map[string]any{"assetId": "USDC", "spenderPublicKeyHex": "1", "limit": "1", "period": "day", "durationSeconds": 1})},
		{http.MethodPut, "/allowances/1", passkey(map[string]any{"limit": "1"})},
		{http.MethodPost, "/allowances/1/extend", passkey(map[string]any{"durationSeconds": 1})},
		{http.MethodDelete, "/allowances/1", passkey(nil)},
		{http.MethodPost, "/rules/confirm", map[string]any{"smartAccountAddress": ruleTestAccount, "txHash": "h", "callerCredentialId": cred}},
	}
	cases := []struct {
		name     string
		strip    bool // drop callerCredentialId
		sessions *stubSessionIssuer
		signers  *stubAccountSigner
		keys     *stubWebauthn
		status   int
		code     string
	}{
		{"anonymous", true, &stubSessionIssuer{}, &stubAccountSigner{callerOwns: true}, &stubWebauthn{keyDataHex: key}, http.StatusUnauthorized, "signer_not_proved"},
		{"not proved in this session", false, &stubSessionIssuer{proved: map[string]bool{}}, &stubAccountSigner{callerOwns: true}, &stubWebauthn{keyDataHex: key}, http.StatusForbidden, "signer_not_proved"},
		{"proved but not a signer", false, &stubSessionIssuer{}, &stubAccountSigner{}, &stubWebauthn{keyDataHex: key}, http.StatusForbidden, "not_a_signer"},
		{"unknown account", false, &stubSessionIssuer{}, &stubAccountSigner{callerOwnsErr: webapp.ErrAccountSignerUnknownAccount}, &stubWebauthn{keyDataHex: key}, http.StatusNotFound, "unknown_account"},
		{"owner", false, &stubSessionIssuer{}, &stubAccountSigner{callerOwns: true}, &stubWebauthn{keyDataHex: "0x" + key}, http.StatusOK, ""},
	}
	for _, tc := range cases {
		for _, rt := range routes {
			t.Run(tc.name+" "+rt.method+" "+rt.path, func(t *testing.T) {
				if tc.strip && (rt.method == http.MethodGet || rt.path == "/rules/confirm") {
					t.Skip("without a credential, list and confirm are a delegated caller's (covered below)")
				}
				body := rt.body
				if tc.strip {
					body = map[string]any{}
					for k, v := range rt.body {
						if k != "callerCredentialId" {
							body[k] = v
						}
					}
				}
				svc := &stubRuleAdmin{confirm: webapp.ConfirmRuleResult{Function: "add_context_rule"}}
				w := serveRuleAdmin(t, rulesAdminRouterAuth(svc, &config.Config{}, &stubAudit{}, tc.sessions, tc.signers, tc.keys), rt.method, rt.path, body)
				require.Equal(t, tc.status, w.Code, w.Body.String())
				if tc.code != "" {
					assert.Contains(t, w.Body.String(), tc.code)
					assert.Empty(t, svc.called, "nothing is read or built for a refused caller")
				}
			})
		}
	}

	t.Run("proved passkey is not the signing key", func(t *testing.T) {
		svc := &stubRuleAdmin{}
		r := rulesAdminRouterAuth(svc, &config.Config{}, &stubAudit{}, &stubSessionIssuer{}, &stubAccountSigner{callerOwns: true}, &stubWebauthn{keyDataHex: "04ccdd"})
		w := serveRuleAdmin(t, r, http.MethodDelete, "/sessions/1", passkey(nil))
		require.Equal(t, http.StatusForbidden, w.Code)
		assert.Contains(t, w.Body.String(), "not_a_signer")
		assert.Empty(t, svc.called)
	})

	t.Run("proved key unreadable", func(t *testing.T) {
		svc := &stubRuleAdmin{}
		r := rulesAdminRouterAuth(svc, &config.Config{}, &stubAudit{}, &stubSessionIssuer{}, &stubAccountSigner{callerOwns: true}, &stubWebauthn{keyDataHexErr: errors.New("db down")})
		w := serveRuleAdmin(t, r, http.MethodDelete, "/sessions/1", passkey(nil))
		require.Equal(t, http.StatusInternalServerError, w.Code)
		assert.Empty(t, svc.called)
	})

	t.Run("delegated caller needs an account latch-api serves", func(t *testing.T) {
		for _, tc := range []struct {
			err    error
			status int
			code   string
		}{
			{webapp.ErrUnknownAccount, http.StatusNotFound, "unknown_account"},
			{errors.New("db down"), http.StatusInternalServerError, "internal_error"},
			{nil, http.StatusOK, ""},
		} {
			svc := &stubRuleAdmin{knownErr: tc.err}
			w := serveRuleAdmin(t, rulesAdminRouter(svc, &config.Config{}, &stubAudit{}), http.MethodGet, "/rules?smartAccountAddress="+ruleTestAccount, nil)
			require.Equal(t, tc.status, w.Code)
			assert.Contains(t, w.Body.String(), tc.code)
		}
	})
}

func TestContextRulesAdmin_ConfirmAuditSubject(t *testing.T) {
	var meta map[string]any
	audit := auditFunc(func(_ string, m map[string]any) { meta = m })
	svc := &stubRuleAdmin{confirm: webapp.ConfirmRuleResult{Function: "add_context_rule", RuleID: 4}}
	w := serveRuleAdmin(t, rulesAdminRouter(svc, &config.Config{}, audit), http.MethodPost, "/rules/confirm",
		map[string]any{"smartAccountAddress": ruleTestAccount, "txHash": "h"})
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, ruleTestAccount, meta["subject"], "with no session user, the account is the subject")
}

type auditFunc func(userID string, meta map[string]any)

func (f auditFunc) Log(_ context.Context, userID, _, _, _ string, meta map[string]any) {
	f(userID, meta)
}

// F12: a session or allowance add/remove is audited as such, against the
// user who registered the passkey proved in this (anonymous) session.
func TestContextRulesAdmin_ConfirmAuditAction(t *testing.T) {
	tests := []struct {
		res  webapp.ConfirmRuleResult
		want webapp.AuditAction
	}{
		{webapp.ConfirmRuleResult{Function: "add_context_rule", RuleID: 5, Purpose: "session"}, webapp.ActionSessionCreated},
		{webapp.ConfirmRuleResult{Function: "remove_context_rule", RuleID: 5, Purpose: "session"}, webapp.ActionSessionRevoked},
		{webapp.ConfirmRuleResult{Function: "add_context_rule", RuleID: 6, Purpose: "allowance"}, webapp.ActionAllowanceCreated},
		{webapp.ConfirmRuleResult{Function: "remove_context_rule", RuleID: 6, Purpose: "allowance"}, webapp.ActionAllowanceRevoked},
		{webapp.ConfirmRuleResult{Function: "set_spending_limit", RuleID: 6, Purpose: "allowance"}, webapp.ActionSpendingLimitUpdated},
	}
	for _, tc := range tests {
		t.Run(string(tc.want), func(t *testing.T) {
			audit := &recordingRuleAudit{}
			svc := &stubRuleAdmin{confirm: tc.res}
			w := serveRuleAdmin(t, rulesAdminRouter(svc, &config.Config{}, audit), http.MethodPost, "/rules/confirm",
				map[string]any{"smartAccountAddress": ruleTestAccount, "txHash": "h"})
			require.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, []string{string(tc.want)}, audit.actions)
		})
	}

	t.Run("recorded against the proved credential's user", func(t *testing.T) {
		var gotUser string
		var meta map[string]any
		audit := auditFunc(func(userID string, m map[string]any) { gotUser, meta = userID, m })
		svc := &stubRuleAdmin{confirm: webapp.ConfirmRuleResult{Function: "add_context_rule", RuleID: 5, Purpose: "session"}}
		r := rulesAdminRouterAuth(svc, &config.Config{}, audit, &stubSessionIssuer{}, &stubAccountSigner{callerOwns: true}, &stubWebauthn{userID: "user-7"})
		w := serveRuleAdmin(t, r, http.MethodPost, "/rules/confirm",
			map[string]any{"smartAccountAddress": ruleTestAccount, "txHash": "h", "callerCredentialId": "cred-1"})
		require.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "user-7", gotUser)
		assert.NotContains(t, meta, "subject")
		assert.Equal(t, "session", meta["purpose"])
	})

	t.Run("credential user lookup fails: the account is the subject", func(t *testing.T) {
		var gotUser string
		var meta map[string]any
		audit := auditFunc(func(userID string, m map[string]any) { gotUser, meta = userID, m })
		svc := &stubRuleAdmin{confirm: webapp.ConfirmRuleResult{Function: "add_context_rule", RuleID: 5}}
		r := rulesAdminRouterAuth(svc, &config.Config{}, audit, &stubSessionIssuer{}, &stubAccountSigner{callerOwns: true}, &stubWebauthn{userIDErr: errors.New("db down")})
		w := serveRuleAdmin(t, r, http.MethodPost, "/rules/confirm",
			map[string]any{"smartAccountAddress": ruleTestAccount, "txHash": "h", "callerCredentialId": "cred-1"})
		require.Equal(t, http.StatusOK, w.Code)
		assert.Empty(t, gotUser)
		assert.Equal(t, ruleTestAccount, meta["subject"])
	})
}

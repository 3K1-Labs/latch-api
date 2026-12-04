package webapp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/latch/backend/internal/service/webapp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMultisigProposalsCreate_Success(t *testing.T) {
	stub := &stubMultisigProposal{createResult: webapp.ProposalSummary{
		ID: "prop-1", AuthDigestHex: "digest", ValidUntilLedger: 1000, ContextRuleID: 1, SignaturePayloadHex: "payload",
	}}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals", h.Create)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals", postJSONBody(map[string]any{
		"smartAccountAddress": "CADDRESS",
		"operationKind":       "counter_increment",
		"targetContractId":    "CTARGET",
	})), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"id":"prop-1"`)
}

func TestMultisigProposalsCreate_InvalidBody(t *testing.T) {
	h := NewMultisigProposalsHandler(&stubMultisigProposal{}, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals", h.Create)

	req := httptest.NewRequest(http.MethodPost, "/multisig/proposals", postJSONBody(map[string]any{}))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestMultisigProposalsCreate_NoContextRule(t *testing.T) {
	stub := &stubMultisigProposal{createErr: webapp.ErrMultisigNoContextRule}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals", h.Create)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals", postJSONBody(map[string]any{
		"smartAccountAddress": "CADDRESS",
		"operationKind":       "sac_transfer",
		"assetId":             "USDC",
		"recipient":           "GADDR",
		"amount":              "1",
	})), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), `"code":"NO_CONTEXT_RULE"`)
}

func TestMultisigProposalsList_Success(t *testing.T) {
	stub := &stubMultisigProposal{listThreshold: 2, listProposals: []webapp.ProposalListItem{
		{ID: "prop-1", Status: "pending", OperationKind: "counter_increment"},
	}}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.GET("/multisig/proposals", h.List)

	req := withSessionUserID(httptest.NewRequest(http.MethodGet, "/multisig/proposals?account=CADDRESS", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"threshold":2`)
}

func TestMultisigProposalsList_MissingAccount(t *testing.T) {
	h := NewMultisigProposalsHandler(&stubMultisigProposal{}, testCfg(), &stubAudit{})
	r := gin.New()
	r.GET("/multisig/proposals", h.List)

	req := httptest.NewRequest(http.MethodGet, "/multisig/proposals", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestMultisigProposalsGet_Success(t *testing.T) {
	stub := &stubMultisigProposal{detail: webapp.ProposalDetail{
		Account:  webapp.MultisigAccountRef{SmartAccountAddress: "CADDRESS", Threshold: 2},
		Proposal: webapp.ProposalFull{ID: "prop-1", Status: "pending"},
	}}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.GET("/multisig/proposals/:id", h.Get)

	req := withSessionUserID(httptest.NewRequest(http.MethodGet, "/multisig/proposals/prop-1", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"smartAccountAddress":"CADDRESS"`)
}

func TestMultisigProposalsGet_NotFound(t *testing.T) {
	stub := &stubMultisigProposal{detailErr: webapp.ErrMultisigProposalNotFound}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.GET("/multisig/proposals/:id", h.Get)

	req := withSessionUserID(httptest.NewRequest(http.MethodGet, "/multisig/proposals/prop-1", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestMultisigProposalsRefresh_Success(t *testing.T) {
	stub := &stubMultisigProposal{refreshResult: webapp.RefreshResult{Refreshed: true, ValidUntilLedger: 2000, AuthDigestHex: "newdigest"}}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals/:id/refresh", h.Refresh)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals/prop-1/refresh", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"refreshed":true`)
}

func TestMultisigProposalsExecute_Success(t *testing.T) {
	stub := &stubMultisigProposal{executeResult: webapp.SubmitResult{Hash: "deadbeef", Status: "SUCCESS"}}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals/:id/execute", h.Execute)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals/prop-1/execute", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"hash":"deadbeef"`)
	assert.Contains(t, w.Body.String(), `"executed":true`)
	assert.Contains(t, w.Body.String(), `"membersPending":false`)
}

// F12: a signer or threshold change is audited at execute; other kinds aren't.
func TestMultisigProposalsExecute_AuditsRuleChange(t *testing.T) {
	tests := []struct {
		kind string
		want []string
	}{
		{"set_threshold", []string{string(webapp.ActionThresholdUpdated)}},
		{"add_signer", []string{string(webapp.ActionRuleSignerAdded)}},
		{"remove_signer", []string{string(webapp.ActionRuleSignerRemoved)}},
		{"", nil},
	}
	for _, tc := range tests {
		t.Run(tc.kind, func(t *testing.T) {
			audit := &recordingRuleAudit{}
			stub := &stubMultisigProposal{executeResult: webapp.SubmitResult{Hash: "h", Status: "SUCCESS", RuleChange: tc.kind}}
			r := gin.New()
			r.POST("/multisig/proposals/:id/execute", NewMultisigProposalsHandler(stub, testCfg(), audit).Execute)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals/prop-1/execute", nil), "user-1"))
			require.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, tc.want, audit.actions)
		})
	}
}

// F10: a change that landed but whose member rows wait on the reconciler is
// a success, not a 500.
func TestMultisigProposalsExecute_MembersPending(t *testing.T) {
	stub := &stubMultisigProposal{executeResult: webapp.SubmitResult{Hash: "deadbeef", Status: "PENDING", MembersPending: true}}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals/:id/execute", h.Execute)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals/prop-1/execute", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"executed":true`)
	assert.Contains(t, w.Body.String(), `"membersPending":true`)
}

func TestMultisigProposalsExecute_ThresholdNotMet(t *testing.T) {
	stub := &stubMultisigProposal{executeErr: webapp.ErrMultisigThresholdNotMet}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals/:id/execute", h.Execute)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals/prop-1/execute", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusConflict, w.Code)
}

func TestMultisigProposalsExecute_Refreshed(t *testing.T) {
	stub := &stubMultisigProposal{executeErr: webapp.ErrMultisigProposalRefreshed}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals/:id/execute", h.Execute)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals/prop-1/execute", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), `"code":"PROPOSAL_REFRESHED"`)
	assert.Contains(t, w.Body.String(), `"refreshed":true`)
}

func TestMultisigProposalsApproveWebauthn_Success(t *testing.T) {
	stub := &stubMultisigProposal{approvalID: "approval-1"}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals/:id/approve/webauthn", h.ApproveWebauthn)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals/prop-1/approve/webauthn", postJSONBody(map[string]any{
		"memberId": "m1", "sigDataXdrHex": "aabbcc",
	})), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"approvalId":"approval-1"`)
}

func TestMultisigProposalsApproveWebauthn_InvalidBody(t *testing.T) {
	h := NewMultisigProposalsHandler(&stubMultisigProposal{}, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals/:id/approve/webauthn", h.ApproveWebauthn)

	req := httptest.NewRequest(http.MethodPost, "/multisig/proposals/prop-1/approve/webauthn", postJSONBody(map[string]any{}))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestMultisigProposalsApproveDelegatedBegin_Success(t *testing.T) {
	stub := &stubMultisigProposal{beginResult: webapp.DelegatedBeginResult{
		DelegatedCheckAuthTemplate: webapp.DelegatedCheckAuthTemplate{
			AuthDigestHex: "digest", PreimageXdrBase64: "AAAA", EntryTemplateXdrBase64: "BBBB",
		},
		SignerAddress: "GADDR", ValidUntilLedger: 1000,
	}}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals/:id/approve/delegated/begin", h.ApproveDelegatedBegin)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals/prop-1/approve/delegated/begin", postJSONBody(map[string]any{
		"memberId": "m1",
	})), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"signerAddress":"GADDR"`)
	assert.Contains(t, w.Body.String(), `"gAddressPreimageXdr":"AAAA"`)
}

func TestMultisigProposalsApproveDelegatedFinish_Success(t *testing.T) {
	stub := &stubMultisigProposal{finishID: "approval-1"}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals/:id/approve/delegated/finish", h.ApproveDelegatedFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals/prop-1/approve/delegated/finish", postJSONBody(map[string]any{
		"memberId": "m1", "signedAuthEntryBase64": "AAAA", "signerAddress": "GADDR",
	})), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"approvalId":"approval-1"`)
}

func TestMultisigProposalsApproveDelegatedFinish_NotStarted(t *testing.T) {
	stub := &stubMultisigProposal{finishErr: webapp.ErrMultisigApprovalNotStarted}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals/:id/approve/delegated/finish", h.ApproveDelegatedFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals/prop-1/approve/delegated/finish", postJSONBody(map[string]any{
		"memberId": "m1", "signedAuthEntryBase64": "AAAA", "signerAddress": "GADDR",
	})), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestMultisigProposalsCreate_RuleChangeFields(t *testing.T) {
	stub := &stubMultisigProposal{createResult: webapp.ProposalSummary{ID: "prop-2"}}
	h := NewMultisigProposalsHandler(stub, testCfg(), &stubAudit{})
	r := gin.New()
	r.POST("/multisig/proposals", h.Create)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/multisig/proposals", postJSONBody(map[string]any{
		"smartAccountAddress": "CADDRESS",
		"operationKind":       "add_signer",
		"threshold":           2,
		"memberId":            "m-1",
		"newMember":           map[string]any{"memberType": "delegated", "gAddress": "GADDR", "label": "Ops"},
	})), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, uint32(2), stub.createInput.Threshold)
	assert.Equal(t, "m-1", stub.createInput.MemberID)
	assert.Equal(t, webapp.NewMultisigMember{MemberType: "delegated", GAddress: "GADDR", Label: "Ops"}, stub.createInput.NewMember)
}

func TestMultisigErrorResponse_RuleChanges(t *testing.T) {
	tests := []struct {
		err    error
		status int
		code   string
	}{
		{fmt.Errorf("%w: threshold is already 1", webapp.ErrMultisigRuleChangeInvalid), http.StatusBadRequest, "validation_error"},
		{fmt.Errorf("%w: threshold", webapp.ErrPolicyNotAvailable), http.StatusServiceUnavailable, "policy_not_available"},
		{fmt.Errorf("%w: db down", webapp.ErrMultisigMembersNotUpdated), http.StatusInternalServerError, "members_not_updated"},
	}
	for _, tc := range tests {
		t.Run(tc.code, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			multisigErrorResponse(c, tc.err)
			assert.Equal(t, tc.status, w.Code)
			assert.Contains(t, w.Body.String(), `"code":"`+tc.code+`"`)
			assert.NotContains(t, w.Body.String(), "db down", "internal detail stays server-side")
		})
	}
}

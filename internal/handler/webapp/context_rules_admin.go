package webapp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/latch/backend/internal/config"
	"github.com/latch/backend/internal/middleware"
	"github.com/latch/backend/internal/service/webapp"
	"github.com/latch/backend/internal/webappx"
)

// ruleAdminService is *webapp.RuleAdminService.
type ruleAdminService interface {
	ListRules(ctx context.Context, account string) ([]webapp.RuleView, error)
	CreateSession(ctx context.Context, in webapp.CreateSessionInput) (webapp.RuleBuildResult, error)
	CreateAllowance(ctx context.Context, in webapp.CreateAllowanceInput, catalog []webapp.CatalogAsset) (webapp.RuleBuildResult, error)
	UpdateAllowanceLimit(ctx context.Context, in webapp.UpdateAllowanceInput, catalog []webapp.CatalogAsset) (webapp.RuleBuildResult, error)
	RevokeRule(ctx context.Context, in webapp.RuleChangeInput) (webapp.RuleBuildResult, error)
	ExtendRule(ctx context.Context, in webapp.RuleChangeInput) (webapp.RuleBuildResult, error)
	ConfirmRuleChange(ctx context.Context, account, txHash string) (webapp.ConfirmRuleResult, error)
	RequireKnownAccount(ctx context.Context, account string) error
}

// credentialKeyReader is *webapp.WebAuthnService: the keyDataHex a passkey
// credential signs with, and the user who registered it.
type credentialKeyReader interface {
	GetCredentialKeyDataHex(ctx context.Context, credentialID string) (string, error)
	GetCredentialUserID(ctx context.Context, credentialID string) (string, error)
}

// ContextRulesAdminHandler serves the web extension's session, allowance
// and rule-list routes under /api/smart-account. Each build returns a
// transaction for the owner to sign; the extension submits it through
// /api/transaction/submit-webauthn or submit-delegated (Latch sponsors the
// fee) and then calls /api/smart-account/rules/confirm. Returns alreadyConfigured with ruleId when the same rule exists, with expiryDiffers true when it expires more than an hour from the requested durationSeconds (offer extend). Answers 409 rule_change_pending when the same rule was built in the last few minutes and may still be landing.
type ContextRulesAdminHandler struct {
	svc              ruleAdminService
	cfg              *config.Config
	auditSvc         auditService
	sessionSvc       sessionService
	accountSignerSvc accountSignerService
	credentials      credentialKeyReader
}

func NewContextRulesAdminHandler(svc ruleAdminService, cfg *config.Config, auditSvc auditService, sessionSvc sessionService, accountSignerSvc accountSignerService, credentials credentialKeyReader) *ContextRulesAdminHandler {
	return &ContextRulesAdminHandler{svc: svc, cfg: cfg, auditSvc: auditSvc, sessionSvc: sessionSvc, accountSignerSvc: accountSignerSvc, credentials: credentials}
}

// adminSignerRequest is the owner key that signs a change, and the passkey
// the caller proved in this session (required when signerType is passkey).
type adminSignerRequest struct {
	SignerType         string `json:"signerType" binding:"required"`
	KeyDataHex         string `json:"keyDataHex,omitempty"`
	PublicKeyHex       string `json:"publicKeyHex,omitempty"`
	GAddress           string `json:"gAddress,omitempty"`
	CallerCredentialID string `json:"callerCredentialId,omitempty"`
}

func (a adminSignerRequest) signer() webapp.AdminSigner {
	return webapp.AdminSigner{Type: a.SignerType, KeyDataHex: a.KeyDataHex, PublicKeyHex: a.PublicKeyHex, GAddress: a.GAddress}
}

type createSessionRequest struct {
	adminSignerRequest
	Network             string   `json:"network,omitempty"`
	SmartAccountAddress string   `json:"smartAccountAddress" binding:"required"`
	TargetContract      string   `json:"targetContract" binding:"required"`
	SessionPublicKeyHex string   `json:"sessionPublicKeyHex" binding:"required"`
	AllowedFns          []string `json:"allowedFns" binding:"required"`
	DurationSeconds     int64    `json:"durationSeconds" binding:"required,gt=0"`
}

type createAllowanceRequest struct {
	adminSignerRequest
	Network             string `json:"network,omitempty"`
	SmartAccountAddress string `json:"smartAccountAddress" binding:"required"`
	AssetID             string `json:"assetId" binding:"required"`
	SpenderPublicKeyHex string `json:"spenderPublicKeyHex" binding:"required"`
	Limit               string `json:"limit" binding:"required"`
	Period              string `json:"period" binding:"required"`
	DurationSeconds     int64  `json:"durationSeconds" binding:"required,gt=0"`
}

type updateAllowanceRequest struct {
	adminSignerRequest
	Network             string `json:"network,omitempty"`
	SmartAccountAddress string `json:"smartAccountAddress" binding:"required"`
	Limit               string `json:"limit" binding:"required"`
}

type revokeRuleRequest struct {
	adminSignerRequest
	Network             string `json:"network,omitempty"`
	SmartAccountAddress string `json:"smartAccountAddress" binding:"required"`
}

type extendRuleRequest struct {
	adminSignerRequest
	Network             string `json:"network,omitempty"`
	SmartAccountAddress string `json:"smartAccountAddress" binding:"required"`
	DurationSeconds     int64  `json:"durationSeconds" binding:"required,gt=0"`
}

type confirmRuleRequest struct {
	Network             string `json:"network,omitempty"`
	SmartAccountAddress string `json:"smartAccountAddress" binding:"required"`
	TxHash              string `json:"txHash" binding:"required"`
	CallerCredentialID  string `json:"callerCredentialId,omitempty"`
}

// authorizeCaller writes the error response and returns false unless the
// caller may manage account's rules:
//   - a passkey caller (callerCredentialId given, or the change is signed with
//     a passkey) must have proved that credential in this session, it must
//     sign this account, and when it signs the change it must be the key the
//     request names;
//   - any other caller, a delegated G-key with no session proof on web yet,
//     only needs the account to be one latch-api serves. Its builds stay safe:
//     only that key can sign them.
func (h *ContextRulesAdminHandler) authorizeCaller(c *gin.Context, account, callerCredentialID string, signer *adminSignerRequest) bool {
	ctx := c.Request.Context()
	passkeySigner := signer != nil && signer.SignerType == "passkey"
	if callerCredentialID == "" && !passkeySigner {
		if err := h.svc.RequireKnownAccount(ctx, account); err != nil {
			failRuleAdmin(c, "check known account", account, err)
			return false
		}
		return true
	}
	if !requireProvedSigner(c, h.sessionSvc, h.accountSignerSvc, callerCredentialID, account) {
		return false
	}
	if !passkeySigner {
		return true
	}
	keyDataHex, err := h.credentials.GetCredentialKeyDataHex(ctx, callerCredentialID)
	if err != nil {
		slog.Error("read proved credential key", "smartAccountAddress", account, "err", err)
		webappx.Fail(c, http.StatusInternalServerError, webappx.ErrInternal, "internal error")
		return false
	}
	if !strings.EqualFold(strings.TrimPrefix(keyDataHex, "0x"), strings.TrimPrefix(signer.KeyDataHex, "0x")) {
		webappx.Fail(c, http.StatusForbidden, webappx.ErrNotASigner, "the passkey proved in this session is not the key that signs this change")
		return false
	}
	return true
}

// auditUserID is who a confirmed change is recorded against: the session's
// user, else the user who registered the passkey proved in this session. A
// delegated caller has neither, and the account is recorded as the subject.
func (h *ContextRulesAdminHandler) auditUserID(c *gin.Context, callerCredentialID string) string {
	if userID := middleware.SessionUserIDFromContext(c.Request.Context()); userID != "" {
		return userID
	}
	if callerCredentialID == "" {
		return ""
	}
	userID, err := h.credentials.GetCredentialUserID(c.Request.Context(), callerCredentialID)
	if err != nil {
		slog.Error("read proved credential's user for audit", "err", err)
		return ""
	}
	return userID
}

func bindRuleRequest(c *gin.Context, req any, network func() string) bool {
	if err := c.ShouldBindJSON(req); err != nil {
		webappx.Fail(c, http.StatusBadRequest, webappx.ErrValidation, "invalid request body")
		return false
	}
	if _, err := webapp.ParseNetwork(network()); err != nil {
		failNetworkResolution(c, err)
		return false
	}
	return true
}

func ruleIDParam(c *gin.Context) (uint32, bool) {
	id, err := strconv.ParseUint(c.Param("ruleId"), 10, 32)
	if err != nil {
		webappx.Fail(c, http.StatusBadRequest, webappx.ErrValidation, "ruleId must be a non-negative integer")
		return 0, false
	}
	return uint32(id), true
}

func (h *ContextRulesAdminHandler) catalog(c *gin.Context) ([]webapp.CatalogAsset, bool) {
	catalog, err := webapp.GetAssetCatalog(webapp.AssetCatalogConfig{
		AllowlistJSON: h.cfg.WebAppAssetAllowlistJSON,
		NativeSAC:     h.cfg.NativeSACID,
		USDCSAC:       h.cfg.WebAppUSDCSACAddress,
	})
	if err != nil {
		slog.Error("load asset catalog", "err", err)
		webappx.Fail(c, http.StatusInternalServerError, webappx.ErrInternal, "internal error")
		return nil, false
	}
	return catalog, true
}

func ruleBuildResponse(r webapp.RuleBuildResult) gin.H {
	if r.AlreadyConfigured {
		return gin.H{"alreadyConfigured": true, "ruleId": r.RuleID, "ruleValidUntil": r.RuleValidUntil, "expiryDiffers": r.ExpiryDiffers}
	}
	b := r.BuildAuthTransactionResult
	return gin.H{
		"alreadyConfigured":          false,
		"ruleId":                     r.RuleID,
		"ruleValidUntil":             r.RuleValidUntil,
		"txXdr":                      b.TxXdr,
		"authEntryXdr":               b.AuthEntryXdr,
		"authEntriesXdr":             b.AuthEntriesXdr,
		"smartAccountAuthEntryIndex": b.SmartAccountAuthEntryIndex,
		"contextRuleId":              b.ContextRuleID,
		"contextRuleIds":             b.ContextRuleIDs,
		"authDigestHex":              b.AuthDigestHex,
		"signaturePayloadHex":        b.SignaturePayloadHex,
		"validUntilLedger":           b.ValidUntilLedger,
		"submitMethod":               b.SubmitMethod,
		"smartAccountAuthEntryXdr":   b.SmartAccountAuthEntryXdr,
		"gAddressPreimageXdr":        b.GAddressPreimageXdr,
		"gAddressEntryTemplateXdr":   b.GAddressEntryTemplateXdr,
		"delegatedAuthG":             b.DelegatedAuthG,
	}
}

func failRuleAdmin(c *gin.Context, op, account string, err error) {
	if failGasless(c, err) {
		return
	}
	status, code, msg := http.StatusInternalServerError, webappx.ErrInternal, "internal error"
	switch {
	case errors.Is(err, webapp.ErrInvalidRuleParams), errors.Is(err, webapp.ErrChainCallNotSuccessful), errors.Is(err, webapp.ErrChainCallMismatch):
		status, code, msg = http.StatusBadRequest, webappx.ErrValidation, err.Error()
	case errors.Is(err, webapp.ErrPolicyNotAvailable):
		status, code, msg = http.StatusServiceUnavailable, webappx.ErrPolicyNotAvailable, "this feature is not available on this deployment"
	case errors.Is(err, webapp.ErrNoUsableAdminRule):
		status, code, msg = http.StatusBadRequest, webappx.ErrNoUsableRule, err.Error()
	case errors.Is(err, webapp.ErrContextRuleNotFound):
		status, code, msg = http.StatusNotFound, webappx.ErrContextRuleNotFound, err.Error()
	case errors.Is(err, webapp.ErrRuleNotManageable):
		status, code, msg = http.StatusBadRequest, webappx.ErrRuleNotManageable, err.Error()
	case errors.Is(err, webapp.ErrTargetNotAllowed):
		status, code, msg = http.StatusBadRequest, webappx.ErrTargetNotAllowed, err.Error()
	case errors.Is(err, webapp.ErrRuleExpiryInvalid):
		status, code, msg = http.StatusBadRequest, webappx.ErrRuleExpiryInvalid, err.Error()
	case errors.Is(err, webapp.ErrRuleExists):
		status, code, msg = http.StatusConflict, webappx.ErrRuleExists, err.Error()
	case errors.Is(err, webapp.ErrRuleChangePending):
		status, code, msg = http.StatusConflict, webappx.ErrRuleChangePending, webapp.ErrRuleChangePending.Error()
	case errors.Is(err, webapp.ErrRuleIndexFailed):
		status, code, msg = http.StatusInternalServerError, webappx.ErrRuleIndexFailed, webapp.ErrRuleIndexFailed.Error()
	case errors.Is(err, webapp.ErrUnknownAccount):
		status, code, msg = http.StatusNotFound, webappx.ErrUnknownAccount, "unknown smart account"
	}
	if status >= http.StatusInternalServerError {
		slog.Error(op, "smartAccountAddress", account, "err", err)
	} else {
		slog.Warn(op, "smartAccountAddress", account, "err", err)
	}
	webappx.Fail(c, status, code, msg)
}

// ListRules godoc
// @Summary      List a smart account's context rules
// @Description  Returns the account's live context rules from the rule index (indexing it first if needed), each with purpose, scope, signers, expiry and its policies' current settings read from chain.
// @Tags         smart-account
// @Produce      json
// @Param        smartAccountAddress query string true "Smart account C-address"
// @Param        network query string false "Network (defaults to this deployment's)"
// @Success      200 {object} map[string]any
// @Failure      400 {object} webappErrorResponse
// @Router       /api/smart-account/rules [get]
func (h *ContextRulesAdminHandler) ListRules(c *gin.Context) {
	account := c.Query("smartAccountAddress")
	if account == "" {
		webappx.Fail(c, http.StatusBadRequest, webappx.ErrValidation, "smartAccountAddress is required")
		return
	}
	if _, err := webapp.ParseNetwork(c.Query("network")); err != nil {
		failNetworkResolution(c, err)
		return
	}
	if !h.authorizeCaller(c, account, c.Query("callerCredentialId"), nil) {
		return
	}
	rules, err := h.svc.ListRules(c.Request.Context(), account)
	if err != nil {
		failRuleAdmin(c, "list context rules", account, err)
		return
	}
	out := make([]gin.H, len(rules))
	for i, r := range rules {
		policies := make([]gin.H, len(r.Policies))
		for j, p := range r.Policies {
			pol := gin.H{"kind": p.Kind, "address": p.Address, "policyId": p.PolicyID}
			if p.Threshold != nil {
				pol["threshold"] = *p.Threshold
			}
			if p.AllowedFns != nil {
				pol["allowedFns"] = p.AllowedFns
			}
			if p.SpendingLimit != nil {
				pol["spendingLimit"] = gin.H{
					"limitRaw":         p.SpendingLimit.Limit,
					"periodLedgers":    p.SpendingLimit.PeriodLedgers,
					"spentInWindowRaw": p.SpendingLimit.SpentInWindow,
				}
			}
			policies[j] = pol
		}
		signers := make([]gin.H, len(r.Signers))
		for j, s := range r.Signers {
			signers[j] = gin.H{"kind": s.Kind, "verifierAddress": s.VerifierAddress, "keyDataHex": s.KeyDataHex, "gAddress": s.GAddress, "signerId": s.SignerID}
		}
		out[i] = gin.H{
			"ruleId":            r.RuleID,
			"name":              r.Name,
			"purpose":           r.Purpose,
			"scopeKind":         r.ScopeKind,
			"scopeTarget":       r.ScopeTarget,
			"signers":           signers,
			"policies":          policies,
			"validUntilLedger":  r.ValidUntil,
			"expiresAtEstimate": r.ExpiresAtEstimate,
			"expired":           r.Expired,
		}
	}
	webappx.Success(c, http.StatusOK, gin.H{"rules": out})
}

// CreateSession godoc
// @Summary      Build a session key rule
// @Description  Builds add_context_rule giving sessionPublicKeyHex (ed25519) permission to call only allowedFns on targetContract until durationSeconds from now. The owner signs and submits it, then calls /api/smart-account/rules/confirm.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        body body createSessionRequest true "Session parameters"
// @Success      200 {object} map[string]any
// @Failure      400 {object} webappErrorResponse
// @Failure      409 {object} webappErrorResponse
// @Failure      503 {object} webappErrorResponse
// @Router       /api/smart-account/sessions [post]
func (h *ContextRulesAdminHandler) CreateSession(c *gin.Context) {
	var req createSessionRequest
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.authorizeCaller(c, req.SmartAccountAddress, req.CallerCredentialID, &req.adminSignerRequest) {
		return
	}
	res, err := h.svc.CreateSession(c.Request.Context(), webapp.CreateSessionInput{
		SmartAccountAddress: req.SmartAccountAddress,
		Signer:              req.signer(),
		TargetContract:      req.TargetContract,
		SessionPublicKeyHex: req.SessionPublicKeyHex,
		AllowedFns:          req.AllowedFns,
		Duration:            time.Duration(req.DurationSeconds) * time.Second,
	})
	if err != nil {
		failRuleAdmin(c, "build session", req.SmartAccountAddress, err)
		return
	}
	webappx.Success(c, http.StatusOK, ruleBuildResponse(res))
}

// CreateAllowance godoc
// @Summary      Build an allowance rule
// @Description  Builds add_context_rule letting spenderPublicKeyHex (ed25519) transfer up to limit of assetId per period (day, week or month) until durationSeconds from now. Returns alreadyConfigured with ruleId when the same rule exists, with expiryDiffers true when it expires more than an hour from the requested durationSeconds (offer extend). Answers 409 rule_change_pending when the same rule was built in the last few minutes and may still be landing.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        body body createAllowanceRequest true "Allowance parameters"
// @Success      200 {object} map[string]any
// @Failure      400 {object} webappErrorResponse
// @Failure      409 {object} webappErrorResponse
// @Failure      503 {object} webappErrorResponse
// @Router       /api/smart-account/allowances [post]
func (h *ContextRulesAdminHandler) CreateAllowance(c *gin.Context) {
	var req createAllowanceRequest
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.authorizeCaller(c, req.SmartAccountAddress, req.CallerCredentialID, &req.adminSignerRequest) {
		return
	}
	catalog, ok := h.catalog(c)
	if !ok {
		return
	}
	res, err := h.svc.CreateAllowance(c.Request.Context(), webapp.CreateAllowanceInput{
		SmartAccountAddress: req.SmartAccountAddress,
		Signer:              req.signer(),
		AssetID:             req.AssetID,
		SpenderPublicKeyHex: req.SpenderPublicKeyHex,
		Limit:               req.Limit,
		Period:              req.Period,
		Duration:            time.Duration(req.DurationSeconds) * time.Second,
	}, catalog)
	if err != nil {
		failRuleAdmin(c, "build allowance", req.SmartAccountAddress, err)
		return
	}
	webappx.Success(c, http.StatusOK, ruleBuildResponse(res))
}

// UpdateAllowance godoc
// @Summary      Build an allowance limit change
// @Description  Builds set_spending_limit on the spending-limit policy for allowance ruleId.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        ruleId path int true "Allowance rule id"
// @Param        body body updateAllowanceRequest true "New limit"
// @Success      200 {object} map[string]any
// @Failure      400 {object} webappErrorResponse
// @Failure      404 {object} webappErrorResponse
// @Router       /api/smart-account/allowances/{ruleId} [put]
func (h *ContextRulesAdminHandler) UpdateAllowance(c *gin.Context) {
	id, ok := ruleIDParam(c)
	if !ok {
		return
	}
	var req updateAllowanceRequest
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.authorizeCaller(c, req.SmartAccountAddress, req.CallerCredentialID, &req.adminSignerRequest) {
		return
	}
	catalog, ok := h.catalog(c)
	if !ok {
		return
	}
	res, err := h.svc.UpdateAllowanceLimit(c.Request.Context(), webapp.UpdateAllowanceInput{
		SmartAccountAddress: req.SmartAccountAddress,
		Signer:              req.signer(),
		RuleID:              id,
		Limit:               req.Limit,
	}, catalog)
	if err != nil {
		failRuleAdmin(c, "build allowance limit change", req.SmartAccountAddress, err)
		return
	}
	webappx.Success(c, http.StatusOK, ruleBuildResponse(res))
}

func (h *ContextRulesAdminHandler) revoke(c *gin.Context, kind webapp.RuleKind) {
	id, ok := ruleIDParam(c)
	if !ok {
		return
	}
	var req revokeRuleRequest
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.authorizeCaller(c, req.SmartAccountAddress, req.CallerCredentialID, &req.adminSignerRequest) {
		return
	}
	res, err := h.svc.RevokeRule(c.Request.Context(), webapp.RuleChangeInput{
		SmartAccountAddress: req.SmartAccountAddress, Signer: req.signer(), RuleID: id, Kind: kind,
	})
	if err != nil {
		failRuleAdmin(c, "build revoke "+string(kind), req.SmartAccountAddress, err)
		return
	}
	webappx.Success(c, http.StatusOK, ruleBuildResponse(res))
}

func (h *ContextRulesAdminHandler) extend(c *gin.Context, kind webapp.RuleKind) {
	id, ok := ruleIDParam(c)
	if !ok {
		return
	}
	var req extendRuleRequest
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.authorizeCaller(c, req.SmartAccountAddress, req.CallerCredentialID, &req.adminSignerRequest) {
		return
	}
	res, err := h.svc.ExtendRule(c.Request.Context(), webapp.RuleChangeInput{
		SmartAccountAddress: req.SmartAccountAddress, Signer: req.signer(), RuleID: id, Kind: kind,
		Duration: time.Duration(req.DurationSeconds) * time.Second,
	})
	if err != nil {
		failRuleAdmin(c, "build extend "+string(kind), req.SmartAccountAddress, err)
		return
	}
	webappx.Success(c, http.StatusOK, ruleBuildResponse(res))
}

// RevokeSession godoc
// @Summary      Build a session revoke
// @Description  Builds remove_context_rule for session ruleId. Only session rules can be removed through this route.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        ruleId path int true "Session rule id"
// @Param        body body revokeRuleRequest true "Account and owner signer"
// @Success      200 {object} map[string]any
// @Failure      400 {object} webappErrorResponse
// @Failure      404 {object} webappErrorResponse
// @Router       /api/smart-account/sessions/{ruleId} [delete]
func (h *ContextRulesAdminHandler) RevokeSession(c *gin.Context) {
	h.revoke(c, webapp.RuleKindSession)
}

// RevokeAllowance godoc
// @Summary      Build an allowance revoke
// @Description  Builds remove_context_rule for allowance ruleId. Only allowance rules can be removed through this route.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        ruleId path int true "Allowance rule id"
// @Param        body body revokeRuleRequest true "Account and owner signer"
// @Success      200 {object} map[string]any
// @Failure      400 {object} webappErrorResponse
// @Failure      404 {object} webappErrorResponse
// @Router       /api/smart-account/allowances/{ruleId} [delete]
func (h *ContextRulesAdminHandler) RevokeAllowance(c *gin.Context) {
	h.revoke(c, webapp.RuleKindAllowance)
}

// ExtendSession godoc
// @Summary      Build a session expiry change
// @Description  Builds update_context_rule_valid_until setting session ruleId to expire durationSeconds from now.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        ruleId path int true "Session rule id"
// @Param        body body extendRuleRequest true "New lifetime"
// @Success      200 {object} map[string]any
// @Failure      400 {object} webappErrorResponse
// @Failure      404 {object} webappErrorResponse
// @Router       /api/smart-account/sessions/{ruleId}/extend [post]
func (h *ContextRulesAdminHandler) ExtendSession(c *gin.Context) {
	h.extend(c, webapp.RuleKindSession)
}

// ExtendAllowance godoc
// @Summary      Build an allowance expiry change
// @Description  Builds update_context_rule_valid_until setting allowance ruleId to expire durationSeconds from now.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        ruleId path int true "Allowance rule id"
// @Param        body body extendRuleRequest true "New lifetime"
// @Success      200 {object} map[string]any
// @Failure      400 {object} webappErrorResponse
// @Failure      404 {object} webappErrorResponse
// @Router       /api/smart-account/allowances/{ruleId}/extend [post]
func (h *ContextRulesAdminHandler) ExtendAllowance(c *gin.Context) {
	h.extend(c, webapp.RuleKindAllowance)
}

// ConfirmRuleChange godoc
// @Summary      Confirm a submitted context-rule change
// @Description  Re-fetches txHash, checks it settled successfully and was a rule or policy change on smartAccountAddress, then re-reads the account's rules from chain into the index. Safe to retry; rule_index_failed means the change landed and only the retry is needed.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        body body confirmRuleRequest true "Account and transaction hash"
// @Success      200 {object} map[string]any
// @Failure      400 {object} webappErrorResponse
// @Failure      500 {object} webappErrorResponse
// @Router       /api/smart-account/rules/confirm [post]
func (h *ContextRulesAdminHandler) ConfirmRuleChange(c *gin.Context) {
	var req confirmRuleRequest
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.authorizeCaller(c, req.SmartAccountAddress, req.CallerCredentialID, nil) {
		return
	}
	res, err := h.svc.ConfirmRuleChange(c.Request.Context(), req.SmartAccountAddress, req.TxHash)
	if err != nil {
		failRuleAdmin(c, "confirm rule change", req.SmartAccountAddress, err)
		return
	}
	meta := map[string]any{
		"smartAccountAddress": req.SmartAccountAddress,
		"ruleId":              res.RuleID,
		"function":            res.Function,
		"purpose":             res.Purpose,
		"txHash":              req.TxHash,
		"callerCredentialId":  req.CallerCredentialID,
	}
	userID := h.auditUserID(c, req.CallerCredentialID)
	if userID == "" {
		meta["subject"] = req.SmartAccountAddress
	}
	h.auditSvc.Log(c.Request.Context(), userID, string(webapp.RuleChangeAction(res.Function, res.Purpose)), c.ClientIP(), c.Request.UserAgent(), meta)
	webappx.Success(c, http.StatusOK, gin.H{"confirmed": true, "function": res.Function, "ruleId": res.RuleID})
}

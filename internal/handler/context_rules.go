package handler

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/latch/backend/internal/config"
	"github.com/latch/backend/internal/httpx"
	"github.com/latch/backend/internal/middleware"
	"github.com/latch/backend/internal/service"
	"github.com/latch/backend/internal/service/webapp"
)

// ruleAdminService is *webapp.RuleAdminService: build the owner's session
// and allowance changes, confirm them, and list the account's rules.
type ruleAdminService interface {
	ListRules(ctx context.Context, account string) ([]webapp.RuleView, error)
	CreateSession(ctx context.Context, in webapp.CreateSessionInput) (webapp.RuleBuildResult, error)
	CreateAllowance(ctx context.Context, in webapp.CreateAllowanceInput, catalog []webapp.CatalogAsset) (webapp.RuleBuildResult, error)
	UpdateAllowanceLimit(ctx context.Context, in webapp.UpdateAllowanceInput, catalog []webapp.CatalogAsset) (webapp.RuleBuildResult, error)
	RevokeRule(ctx context.Context, in webapp.RuleChangeInput) (webapp.RuleBuildResult, error)
	ExtendRule(ctx context.Context, in webapp.RuleChangeInput) (webapp.RuleBuildResult, error)
	ConfirmRuleChange(ctx context.Context, account, txHash string) (webapp.ConfirmRuleResult, error)
	RequireOwner(ctx context.Context, userID, scope, account string) error
}

// ContextRulesHandler serves /v1/smart-account/rules, /sessions and
// /allowances for latch-mobile. Each build returns a transaction for the
// owner to sign with their admin key; the phone submits it through
// /v1/transaction/submit (Latch sponsors the fee) and then calls
// /v1/smart-account/rules/confirm, which re-reads the account from chain.
type ContextRulesHandler struct {
	svc      ruleAdminService
	cfg      *config.Config
	auditSvc auditService
}

func NewContextRulesHandler(svc ruleAdminService, cfg *config.Config, auditSvc auditService) *ContextRulesHandler {
	return &ContextRulesHandler{svc: svc, cfg: cfg, auditSvc: auditSvc}
}

// adminSignerV1 identifies the owner key that will sign the change.
type adminSignerV1 struct {
	SignerType   string `json:"signer_type" binding:"required"`
	KeyDataHex   string `json:"key_data_hex,omitempty"`
	PublicKeyHex string `json:"public_key_hex,omitempty"`
	SignerG      string `json:"signer_g,omitempty"`
}

func (a adminSignerV1) signer() webapp.AdminSigner {
	return webapp.AdminSigner{Type: a.SignerType, KeyDataHex: a.KeyDataHex, PublicKeyHex: a.PublicKeyHex, GAddress: a.SignerG}
}

type createSessionV1Request struct {
	adminSignerV1
	Network             string   `json:"network,omitempty"`
	SmartAccountAddress string   `json:"smart_account_address" binding:"required"`
	TargetContract      string   `json:"target_contract" binding:"required"`
	SessionPublicKeyHex string   `json:"session_public_key_hex" binding:"required"`
	AllowedFns          []string `json:"allowed_fns" binding:"required"`
	DurationSeconds     int64    `json:"duration_seconds" binding:"required,gt=0"`
}

type createAllowanceV1Request struct {
	adminSignerV1
	Network             string `json:"network,omitempty"`
	SmartAccountAddress string `json:"smart_account_address" binding:"required"`
	AssetID             string `json:"asset_id" binding:"required"`
	SpenderPublicKeyHex string `json:"spender_public_key_hex" binding:"required"`
	Limit               string `json:"limit" binding:"required"`
	Period              string `json:"period" binding:"required"`
	DurationSeconds     int64  `json:"duration_seconds" binding:"required,gt=0"`
}

type updateAllowanceV1Request struct {
	adminSignerV1
	Network             string `json:"network,omitempty"`
	SmartAccountAddress string `json:"smart_account_address" binding:"required"`
	Limit               string `json:"limit" binding:"required"`
}

type revokeRuleV1Request struct {
	adminSignerV1
	Network             string `json:"network,omitempty"`
	SmartAccountAddress string `json:"smart_account_address" binding:"required"`
}

type extendRuleV1Request struct {
	adminSignerV1
	Network             string `json:"network,omitempty"`
	SmartAccountAddress string `json:"smart_account_address" binding:"required"`
	DurationSeconds     int64  `json:"duration_seconds" binding:"required,gt=0"`
}

type confirmRuleV1Request struct {
	Network             string `json:"network,omitempty"`
	SmartAccountAddress string `json:"smart_account_address" binding:"required"`
	TxHash              string `json:"tx_hash" binding:"required"`
}

// bindRuleRequest binds the body and resolves its network, writing the 400
// itself on failure.
func bindRuleRequest(c *gin.Context, req any, network func() string) bool {
	if err := c.ShouldBindJSON(req); err != nil {
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrValidation, "invalid request body")
		return false
	}
	_, ok := resolveRequestNetwork(c, network())
	return ok
}

func ruleIDParam(c *gin.Context) (uint32, bool) {
	id, err := strconv.ParseUint(c.Param("rule_id"), 10, 32)
	if err != nil {
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrValidation, "rule_id must be a non-negative integer")
		return 0, false
	}
	return uint32(id), true
}

func (h *ContextRulesHandler) catalog(c *gin.Context) ([]webapp.CatalogAsset, bool) {
	catalog, err := webapp.GetAssetCatalog(webapp.AssetCatalogConfig{
		AllowlistJSON: h.cfg.WebAppAssetAllowlistJSON,
		NativeSAC:     h.cfg.NativeSACID,
		USDCSAC:       h.cfg.WebAppUSDCSACAddress,
	})
	if err != nil {
		slog.Error("load asset catalog", "err", err)
		httpx.Fail(c, http.StatusInternalServerError, httpx.ErrInternal, "internal error")
		return nil, false
	}
	return catalog, true
}

// requireOwner writes a 404 and returns false unless the caller owns account.
// A stranger's account answers exactly like one that doesn't exist.
func (h *ContextRulesHandler) requireOwner(c *gin.Context, account string) bool {
	ctx := c.Request.Context()
	err := h.svc.RequireOwner(ctx, middleware.UserIDFromContext(ctx), middleware.ScopeFromContext(ctx), account)
	switch {
	case err == nil:
		return true
	case errors.Is(err, webapp.ErrNotAccountOwner):
		slog.Warn("rule route for an account the caller doesn't own", "path", c.FullPath(), "smartAccountAddress", account)
		httpx.Fail(c, http.StatusNotFound, httpx.ErrNotFound, "smart account not found")
	default:
		slog.Error("check smart account owner", "smartAccountAddress", account, "err", err)
		httpx.Fail(c, http.StatusInternalServerError, httpx.ErrInternal, "internal error")
	}
	return false
}

// ruleBuildResponse is the body of every rule build: the transaction to sign
// or, when the rule already exists as asked, just that rule.
func ruleBuildResponse(r webapp.RuleBuildResult) gin.H {
	if r.AlreadyConfigured {
		return gin.H{"already_configured": true, "rule_id": r.RuleID, "rule_valid_until": r.RuleValidUntil, "expiry_differs": r.ExpiryDiffers}
	}
	b := r.BuildAuthTransactionResult
	return gin.H{
		"already_configured":                  false,
		"rule_id":                             r.RuleID,
		"rule_valid_until":                    r.RuleValidUntil,
		"tx_xdr":                              b.TxXdr,
		"auth_entries":                        b.AuthEntriesXdr,
		"smart_account_auth_entry_index":      b.SmartAccountAuthEntryIndex,
		"delegated_native_auth_entry_indices": b.DelegatedNativeAuthEntryIndices,
		"delegated_native_sign_blob_payloads_base64": b.DelegatedNativeSignBlobPayloadsBase64,
		"context_rule_id":       b.ContextRuleID,
		"context_rule_ids":      b.ContextRuleIDs,
		"auth_digest_hex":       b.AuthDigestHex,
		"signature_payload_hex": b.SignaturePayloadHex,
		"valid_until_ledger":    b.ValidUntilLedger,
		// A delegated admin signs the G-address entry, not the smart
		// account's: these say how (same fields as the web response).
		"submit_method":                b.SubmitMethod,
		"smart_account_auth_entry_xdr": b.SmartAccountAuthEntryXdr,
		"g_address_preimage_xdr":       b.GAddressPreimageXdr,
		"g_address_entry_template_xdr": b.GAddressEntryTemplateXdr,
		"delegated_auth_g":             b.DelegatedAuthG,
	}
}

// failRuleAdmin maps a rule build, confirm or list error onto /v1's
// envelope.
func failRuleAdmin(c *gin.Context, op, account string, err error) {
	if failGasless(c, err) {
		return
	}
	status, code, msg := http.StatusInternalServerError, httpx.ErrInternal, "internal error"
	switch {
	case errors.Is(err, webapp.ErrInvalidRuleParams), errors.Is(err, webapp.ErrChainCallNotSuccessful), errors.Is(err, webapp.ErrChainCallMismatch):
		status, code, msg = http.StatusBadRequest, httpx.ErrValidation, err.Error()
	case errors.Is(err, webapp.ErrPolicyNotAvailable):
		status, code, msg = http.StatusServiceUnavailable, httpx.ErrPolicyNotAvailable, "this feature is not available on this deployment"
	case errors.Is(err, webapp.ErrNoUsableAdminRule):
		status, code, msg = http.StatusBadRequest, httpx.ErrNoUsableRule, err.Error()
	case errors.Is(err, webapp.ErrContextRuleNotFound):
		status, code, msg = http.StatusNotFound, httpx.ErrContextRuleNotFound, err.Error()
	case errors.Is(err, webapp.ErrRuleNotManageable):
		status, code, msg = http.StatusBadRequest, httpx.ErrRuleNotManageable, err.Error()
	case errors.Is(err, webapp.ErrTargetNotAllowed):
		status, code, msg = http.StatusBadRequest, httpx.ErrTargetNotAllowed, err.Error()
	case errors.Is(err, webapp.ErrRuleExpiryInvalid):
		status, code, msg = http.StatusBadRequest, httpx.ErrRuleExpiryInvalid, err.Error()
	case errors.Is(err, webapp.ErrRuleExists):
		status, code, msg = http.StatusConflict, httpx.ErrRuleExists, err.Error()
	case errors.Is(err, webapp.ErrRuleChangePending):
		status, code, msg = http.StatusConflict, httpx.ErrRuleChangePending, webapp.ErrRuleChangePending.Error()
	case errors.Is(err, webapp.ErrRuleIndexFailed):
		status, code, msg = http.StatusInternalServerError, httpx.ErrRuleIndexFailed, webapp.ErrRuleIndexFailed.Error()
	case errors.Is(err, webapp.ErrUnknownAccount):
		status, code, msg = http.StatusNotFound, httpx.ErrNotFound, "smart account not found"
	}
	if status >= http.StatusInternalServerError {
		slog.Error(op, "smartAccountAddress", account, "err", err)
	} else {
		slog.Warn(op, "smartAccountAddress", account, "err", err)
	}
	httpx.Fail(c, status, code, msg)
}

// ListRules godoc
// @Summary      List a smart account's context rules
// @Description  Returns the account's live context rules from the rule index (indexing the account first if needed), each with its purpose, scope, signers, expiry and its policies' current settings read from chain.
// @Tags         smart-account
// @Produce      json
// @Param        smart_account_address query string true "Smart account C-address"
// @Param        network query string false "Network (defaults to this deployment's)"
// @Success      200 {object} map[string]any
// @Failure      400 {object} apiErrorResponse
// @Security     BearerAuth
// @Router       /v1/smart-account/rules [get]
func (h *ContextRulesHandler) ListRules(c *gin.Context) {
	account := c.Query("smart_account_address")
	if account == "" {
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrValidation, "smart_account_address is required")
		return
	}
	if _, ok := resolveRequestNetwork(c, c.Query("network")); !ok {
		return
	}
	if !h.requireOwner(c, account) {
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
			pol := gin.H{"kind": p.Kind, "address": p.Address, "policy_id": p.PolicyID}
			if p.Threshold != nil {
				pol["threshold"] = *p.Threshold
			}
			if p.AllowedFns != nil {
				pol["allowed_fns"] = p.AllowedFns
			}
			if p.SpendingLimit != nil {
				pol["spending_limit"] = gin.H{
					"limit_raw":           p.SpendingLimit.Limit,
					"period_ledgers":      p.SpendingLimit.PeriodLedgers,
					"spent_in_window_raw": p.SpendingLimit.SpentInWindow,
				}
			}
			policies[j] = pol
		}
		signers := make([]gin.H, len(r.Signers))
		for j, s := range r.Signers {
			signers[j] = gin.H{"kind": s.Kind, "verifier_address": s.VerifierAddress, "key_data_hex": s.KeyDataHex, "g_address": s.GAddress, "signer_id": s.SignerID}
		}
		out[i] = gin.H{
			"rule_id":             r.RuleID,
			"name":                r.Name,
			"purpose":             r.Purpose,
			"scope_kind":          r.ScopeKind,
			"scope_target":        r.ScopeTarget,
			"signers":             signers,
			"policies":            policies,
			"valid_until_ledger":  r.ValidUntil,
			"expires_at_estimate": r.ExpiresAtEstimate,
			"expired":             r.Expired,
		}
	}
	httpx.Success(c, http.StatusOK, gin.H{"rules": out})
}

// CreateSession godoc
// @Summary      Build a session key rule
// @Description  Builds add_context_rule giving session_public_key_hex (ed25519) permission to call only allowed_fns on target_contract until duration_seconds from now. The owner signs it with their admin key, submits it via /v1/transaction/submit, then calls /v1/smart-account/rules/confirm. Returns already_configured with the rule id when the same session exists, with expiry_differs true when that rule expires more than an hour from the requested duration (offer extend). Answers 409 RULE_CHANGE_PENDING when the same session was built in the last few minutes and may still be landing.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        body body createSessionV1Request true "Session parameters"
// @Success      200 {object} map[string]any
// @Failure      400 {object} apiErrorResponse
// @Failure      409 {object} apiErrorResponse
// @Failure      503 {object} apiErrorResponse
// @Security     BearerAuth
// @Router       /v1/smart-account/sessions [post]
func (h *ContextRulesHandler) CreateSession(c *gin.Context) {
	var req createSessionV1Request
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.requireOwner(c, req.SmartAccountAddress) {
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
	httpx.Success(c, http.StatusOK, ruleBuildResponse(res))
}

// CreateAllowance godoc
// @Summary      Build an allowance rule
// @Description  Builds add_context_rule letting spender_public_key_hex (ed25519) transfer up to limit of asset_id per period (day, week or month) until duration_seconds from now. Submit and confirm as for sessions. Returns already_configured with expiry_differs as for sessions, and 409 RULE_CHANGE_PENDING for a duplicate build in flight.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        body body createAllowanceV1Request true "Allowance parameters"
// @Success      200 {object} map[string]any
// @Failure      400 {object} apiErrorResponse
// @Failure      409 {object} apiErrorResponse
// @Failure      503 {object} apiErrorResponse
// @Security     BearerAuth
// @Router       /v1/smart-account/allowances [post]
func (h *ContextRulesHandler) CreateAllowance(c *gin.Context) {
	var req createAllowanceV1Request
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.requireOwner(c, req.SmartAccountAddress) {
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
	httpx.Success(c, http.StatusOK, ruleBuildResponse(res))
}

// UpdateAllowance godoc
// @Summary      Build an allowance limit change
// @Description  Builds set_spending_limit on the spending-limit policy for allowance rule_id. Submit and confirm as for sessions.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        rule_id path int true "Allowance rule id"
// @Param        body body updateAllowanceV1Request true "New limit"
// @Success      200 {object} map[string]any
// @Failure      400 {object} apiErrorResponse
// @Failure      404 {object} apiErrorResponse
// @Security     BearerAuth
// @Router       /v1/smart-account/allowances/{rule_id} [put]
func (h *ContextRulesHandler) UpdateAllowance(c *gin.Context) {
	id, ok := ruleIDParam(c)
	if !ok {
		return
	}
	var req updateAllowanceV1Request
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.requireOwner(c, req.SmartAccountAddress) {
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
	httpx.Success(c, http.StatusOK, ruleBuildResponse(res))
}

func (h *ContextRulesHandler) revoke(c *gin.Context, kind webapp.RuleKind) {
	id, ok := ruleIDParam(c)
	if !ok {
		return
	}
	var req revokeRuleV1Request
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.requireOwner(c, req.SmartAccountAddress) {
		return
	}
	res, err := h.svc.RevokeRule(c.Request.Context(), webapp.RuleChangeInput{
		SmartAccountAddress: req.SmartAccountAddress, Signer: req.signer(), RuleID: id, Kind: kind,
	})
	if err != nil {
		failRuleAdmin(c, "build revoke "+string(kind), req.SmartAccountAddress, err)
		return
	}
	httpx.Success(c, http.StatusOK, ruleBuildResponse(res))
}

func (h *ContextRulesHandler) extend(c *gin.Context, kind webapp.RuleKind) {
	id, ok := ruleIDParam(c)
	if !ok {
		return
	}
	var req extendRuleV1Request
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.requireOwner(c, req.SmartAccountAddress) {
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
	httpx.Success(c, http.StatusOK, ruleBuildResponse(res))
}

// RevokeSession godoc
// @Summary      Build a session revoke
// @Description  Builds remove_context_rule for session rule_id. Only session rules can be removed through this route. Submit and confirm as for sessions.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        rule_id path int true "Session rule id"
// @Param        body body revokeRuleV1Request true "Account and owner signer"
// @Success      200 {object} map[string]any
// @Failure      400 {object} apiErrorResponse
// @Failure      404 {object} apiErrorResponse
// @Security     BearerAuth
// @Router       /v1/smart-account/sessions/{rule_id} [delete]
func (h *ContextRulesHandler) RevokeSession(c *gin.Context) { h.revoke(c, webapp.RuleKindSession) }

// RevokeAllowance godoc
// @Summary      Build an allowance revoke
// @Description  Builds remove_context_rule for allowance rule_id. Only allowance rules can be removed through this route.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        rule_id path int true "Allowance rule id"
// @Param        body body revokeRuleV1Request true "Account and owner signer"
// @Success      200 {object} map[string]any
// @Failure      400 {object} apiErrorResponse
// @Failure      404 {object} apiErrorResponse
// @Security     BearerAuth
// @Router       /v1/smart-account/allowances/{rule_id} [delete]
func (h *ContextRulesHandler) RevokeAllowance(c *gin.Context) { h.revoke(c, webapp.RuleKindAllowance) }

// ExtendSession godoc
// @Summary      Build a session expiry change
// @Description  Builds update_context_rule_valid_until setting session rule_id to expire duration_seconds from now.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        rule_id path int true "Session rule id"
// @Param        body body extendRuleV1Request true "New lifetime"
// @Success      200 {object} map[string]any
// @Failure      400 {object} apiErrorResponse
// @Failure      404 {object} apiErrorResponse
// @Security     BearerAuth
// @Router       /v1/smart-account/sessions/{rule_id}/extend [post]
func (h *ContextRulesHandler) ExtendSession(c *gin.Context) { h.extend(c, webapp.RuleKindSession) }

// ExtendAllowance godoc
// @Summary      Build an allowance expiry change
// @Description  Builds update_context_rule_valid_until setting allowance rule_id to expire duration_seconds from now.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        rule_id path int true "Allowance rule id"
// @Param        body body extendRuleV1Request true "New lifetime"
// @Success      200 {object} map[string]any
// @Failure      400 {object} apiErrorResponse
// @Failure      404 {object} apiErrorResponse
// @Security     BearerAuth
// @Router       /v1/smart-account/allowances/{rule_id}/extend [post]
func (h *ContextRulesHandler) ExtendAllowance(c *gin.Context) { h.extend(c, webapp.RuleKindAllowance) }

// ConfirmRuleChange godoc
// @Summary      Confirm a submitted context-rule change
// @Description  Re-fetches tx_hash, checks it settled successfully and was a rule or policy change on smart_account_address, then re-reads the account's rules from chain into the index. Safe to retry; RULE_INDEX_FAILED means the change landed and only the retry is needed.
// @Tags         smart-account
// @Accept       json
// @Produce      json
// @Param        body body confirmRuleV1Request true "Account and transaction hash"
// @Success      200 {object} map[string]any
// @Failure      400 {object} apiErrorResponse
// @Failure      500 {object} apiErrorResponse
// @Security     BearerAuth
// @Router       /v1/smart-account/rules/confirm [post]
func (h *ContextRulesHandler) ConfirmRuleChange(c *gin.Context) {
	var req confirmRuleV1Request
	if !bindRuleRequest(c, &req, func() string { return req.Network }) {
		return
	}
	if !h.requireOwner(c, req.SmartAccountAddress) {
		return
	}
	res, err := h.svc.ConfirmRuleChange(c.Request.Context(), req.SmartAccountAddress, req.TxHash)
	if err != nil {
		failRuleAdmin(c, "confirm rule change", req.SmartAccountAddress, err)
		return
	}
	userID := middleware.UserIDFromContext(c.Request.Context())
	h.auditSvc.Log(c.Request.Context(), userID, string(service.RuleChangeAction(res.Function, res.Purpose)), c.ClientIP(), c.Request.UserAgent(), map[string]any{
		"smartAccountAddress": req.SmartAccountAddress,
		"ruleId":              res.RuleID,
		"function":            res.Function,
		"purpose":             res.Purpose,
		"txHash":              req.TxHash,
	})
	httpx.Success(c, http.StatusOK, gin.H{"confirmed": true, "function": res.Function, "rule_id": res.RuleID})
}

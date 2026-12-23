// Package msig serves the shared multisig service (00-MULTISIG_SPEC §13) at
// two base paths with identical camelCase bodies: /api/multisig/v2 for the
// extension (sid cookie, webapp envelope) and /v1/multisig for mobile (JWT,
// /v1 envelope). Each mount supplies how to read its session and how to
// write its envelope; everything else is shared.
package msig

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/latch/backend/internal/httpx"
	"github.com/latch/backend/internal/middleware"
	"github.com/latch/backend/internal/service/webapp"
	"github.com/latch/backend/internal/webappx"
)

// Service is what the handlers need from webapp.MsigService.
type Service interface {
	Challenge(ctx context.Context, sess webapp.MsigSession, signer webapp.MsigSignerRef, purpose, contextID string) (string, int64, error)
	Verify(ctx context.Context, sess webapp.MsigSession, signer webapp.MsigSignerRef, proof webapp.MsigProof) (string, webapp.MsigSignerRef, int64, error)
	ProvedSigners(ctx context.Context, sess webapp.MsigSession) ([]string, error)
	ForgetSigners(ctx context.Context, sess webapp.MsigSession) error

	ListWallets(ctx context.Context, sess webapp.MsigSession) ([]webapp.MsigWallet, error)
	GetWallet(ctx context.Context, sess webapp.MsigSession, address string) (webapp.MsigWallet, error)
	ImportWallet(ctx context.Context, sess webapp.MsigSession, address string) (webapp.MsigWallet, error)
	PatchWallet(ctx context.Context, sess webapp.MsigSession, address string, name, nickname *string, ownerLabels map[string]string) (webapp.MsigWallet, error)
	CreateOwnerInvite(ctx context.Context, sess webapp.MsigSession, address string, label *string) (webapp.MsigInviteView, string, error)
	ListOwnerInvites(ctx context.Context, sess webapp.MsigSession, address string) ([]webapp.MsigInviteView, error)
	RevokeOwnerInvite(ctx context.Context, sess webapp.MsigSession, address, inviteID string) error

	CreateDraft(ctx context.Context, sess webapp.MsigSession, name, creatorSignerKey string, creatorLabel *string) (webapp.MsigDraftView, error)
	ListDrafts(ctx context.Context, sess webapp.MsigSession) ([]webapp.MsigDraftView, error)
	GetDraft(ctx context.Context, sess webapp.MsigSession, draftID string) (webapp.MsigDraftView, error)
	PatchDraft(ctx context.Context, sess webapp.MsigSession, draftID string, name *string, threshold *int) (webapp.MsigDraftView, error)
	CancelDraft(ctx context.Context, sess webapp.MsigSession, draftID string) (webapp.MsigDraftView, error)
	RemoveDraftOwner(ctx context.Context, sess webapp.MsigSession, draftID, signerKey string) (webapp.MsigDraftView, error)
	CreateDraftInvite(ctx context.Context, sess webapp.MsigSession, draftID string, label *string) (webapp.MsigInviteView, string, error)
	RevokeDraftInvite(ctx context.Context, sess webapp.MsigSession, draftID, inviteID string) (webapp.MsigDraftView, error)
	LockDraft(ctx context.Context, sess webapp.MsigSession, draftID string, threshold int, signerKeys []string) (webapp.MsigDraftView, error)
	UnlockDraft(ctx context.Context, sess webapp.MsigSession, draftID string) (webapp.MsigDraftView, error)
	DeployDraft(ctx context.Context, sess webapp.MsigSession, draftID, configHash string, signer webapp.MsigSignerRef, proof webapp.MsigProof) (webapp.MsigDraftView, error)
	JoinPreview(ctx context.Context, token string) (webapp.MsigJoinPreview, error)
	Join(ctx context.Context, sess webapp.MsigSession, token string, signer webapp.MsigSignerRef, label *string, proof webapp.MsigProof) (webapp.MsigJoinResult, error)

	CreateProposal(ctx context.Context, sess webapp.MsigSession, walletAddress string, op webapp.MsigOperation, createdBy, replacesID string) (webapp.MsigProposalView, error)
	ListProposals(ctx context.Context, sess webapp.MsigSession, wallet, status, cursor string) ([]webapp.MsigProposalView, string, error)
	GetProposal(ctx context.Context, sess webapp.MsigSession, id string) (webapp.MsigProposalView, error)
	Approve(ctx context.Context, id string, in webapp.MsigApprovalInput) (webapp.MsigProposalView, error)
	DelegatedEntry(ctx context.Context, id, signerKey string) (string, string, error)
	Reject(ctx context.Context, sess webapp.MsigSession, id, signerKey string) (webapp.MsigProposalView, error)
	Cancel(ctx context.Context, sess webapp.MsigSession, id, signerKey string) (webapp.MsigProposalView, error)
	Submit(ctx context.Context, sess webapp.MsigSession, id string) (webapp.MsigProposalView, error)
}

// Mount is how one base path reads its session and writes its envelope.
type Mount struct {
	Session func(c *gin.Context) (webapp.MsigSession, bool)
	OK      func(c *gin.Context, status int, data any)
	Fail    func(c *gin.Context, status int, code, message string)
}

// WebappMount reads the sid cookie session and writes the webapp envelope.
func WebappMount() Mount {
	return Mount{
		Session: func(c *gin.Context) (webapp.MsigSession, bool) {
			id := middleware.SessionIDFromContext(c.Request.Context())
			return webapp.MsigSession{Kind: webapp.MsigSessionWebapp, Ref: id}, id != ""
		},
		OK: webappx.Success,
		Fail: func(c *gin.Context, status int, code, message string) {
			webappx.Fail(c, status, webappx.ErrorCode(code), message)
		},
	}
}

// MobileMount reads the JWT subject and writes the /v1 envelope. The
// subject is stable across token refreshes, so a proof isn't lost when the
// access token rotates.
func MobileMount() Mount {
	return Mount{
		Session: func(c *gin.Context) (webapp.MsigSession, bool) {
			sub := middleware.UserIDFromContext(c.Request.Context())
			return webapp.MsigSession{Kind: webapp.MsigSessionMobile, Ref: sub}, sub != ""
		},
		OK: httpx.Success,
		Fail: func(c *gin.Context, status int, code, message string) {
			httpx.Fail(c, status, httpx.ErrorCode(code), message)
		},
	}
}

// Handler serves the routes for one mount.
type Handler struct {
	svc Service
	m   Mount
}

func New(svc Service, m Mount) *Handler { return &Handler{svc: svc, m: m} }

// Register adds every route to g.
func (h *Handler) Register(g *gin.RouterGroup) {
	g.POST("/signers/challenge", h.challenge)
	g.POST("/signers/verify", h.verify)
	g.GET("/signers", h.listSigners)
	g.DELETE("/signers", h.forgetSigners)

	g.GET("/wallets", h.listWallets)
	g.GET("/wallets/:address", h.getWallet)
	g.POST("/wallets/:address/import", h.importWallet)
	g.PATCH("/wallets/:address", h.patchWallet)
	g.POST("/wallets/:address/owner-invites", h.createOwnerInvite)
	g.GET("/wallets/:address/owner-invites", h.listOwnerInvites)
	g.DELETE("/wallets/:address/owner-invites/:inviteId", h.revokeOwnerInvite)

	g.POST("/drafts", h.createDraft)
	g.GET("/drafts", h.listDrafts)
	g.GET("/drafts/:id", h.getDraft)
	g.PATCH("/drafts/:id", h.patchDraft)
	g.DELETE("/drafts/:id", h.cancelDraft)
	g.DELETE("/drafts/:id/owners", h.removeDraftOwner)
	g.POST("/drafts/:id/invites", h.createDraftInvite)
	g.DELETE("/drafts/:id/invites/:inviteId", h.revokeDraftInvite)
	g.POST("/drafts/:id/lock", h.lockDraft)
	g.POST("/drafts/:id/unlock", h.unlockDraft)
	g.POST("/drafts/:id/deploy", h.deployDraft)
	g.POST("/join/preview", h.joinPreview)
	g.POST("/join", h.join)

	g.POST("/proposals", h.createProposal)
	g.GET("/proposals", h.listProposals)
	g.GET("/proposals/:id", h.getProposal)
	g.POST("/proposals/:id/approvals", h.approve)
	g.POST("/proposals/:id/delegated-entry", h.delegatedEntry)
	g.POST("/proposals/:id/rejections", h.reject)
	g.POST("/proposals/:id/cancel", h.cancel)
	g.POST("/proposals/:id/submit", h.submit)
}

func (h *Handler) session(c *gin.Context) (webapp.MsigSession, bool) {
	sess, ok := h.m.Session(c)
	if !ok {
		h.m.Fail(c, http.StatusUnauthorized, "unauthorized", "no session")
	}
	return sess, ok
}

func (h *Handler) bind(c *gin.Context, v any) bool {
	if err := c.ShouldBindJSON(v); err != nil {
		h.m.Fail(c, http.StatusBadRequest, "invalid_request", "invalid request body")
		return false
	}
	return true
}

// respond writes data, or maps err to its spec status and code.
func (h *Handler) respond(c *gin.Context, status int, data any, err error) {
	if err == nil {
		h.m.OK(c, status, data)
		return
	}
	var me *webapp.MsigError
	if errors.As(err, &me) {
		h.m.Fail(c, me.Status, me.Code, me.Message)
		return
	}
	// Never log bodies, signatures, tokens or full keys (spec §14).
	slog.Error("multisig v2 request failed", "path", c.FullPath(), "err", err)
	h.m.Fail(c, http.StatusInternalServerError, "internal_error", "internal error")
}

// ── keys ───────────────────────────────────────────────────────────────────

func (h *Handler) challenge(c *gin.Context) {
	sess, ok := h.session(c)
	var req struct {
		Signer    webapp.MsigSignerRef `json:"signer"`
		Purpose   string               `json:"purpose"`
		ContextID string               `json:"contextId"`
	}
	if !ok || !h.bind(c, &req) {
		return
	}
	nonce, expires, err := h.svc.Challenge(c.Request.Context(), sess, req.Signer, req.Purpose, req.ContextID)
	h.respond(c, http.StatusOK, gin.H{"nonceHex": nonce, "expiresAt": expires}, err)
}

func (h *Handler) verify(c *gin.Context) {
	sess, ok := h.session(c)
	var req struct {
		Signer webapp.MsigSignerRef `json:"signer"`
		Proof  webapp.MsigProof     `json:"proof"`
	}
	if !ok || !h.bind(c, &req) {
		return
	}
	key, ref, until, err := h.svc.Verify(c.Request.Context(), sess, req.Signer, req.Proof)
	h.respond(c, http.StatusOK, gin.H{"signerKey": key, "signer": ref, "provedUntil": until}, err)
}

func (h *Handler) listSigners(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	keys, err := h.svc.ProvedSigners(c.Request.Context(), sess)
	h.respond(c, http.StatusOK, gin.H{"signerKeys": keys}, err)
}

func (h *Handler) forgetSigners(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	err := h.svc.ForgetSigners(c.Request.Context(), sess)
	h.respond(c, http.StatusOK, gin.H{"signerKeys": []string{}}, err)
}

// ── wallets ────────────────────────────────────────────────────────────────

func (h *Handler) listWallets(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	wallets, err := h.svc.ListWallets(c.Request.Context(), sess)
	h.respond(c, http.StatusOK, gin.H{"wallets": wallets}, err)
}

func (h *Handler) getWallet(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	w, err := h.svc.GetWallet(c.Request.Context(), sess, c.Param("address"))
	h.respond(c, http.StatusOK, w, err)
}

func (h *Handler) importWallet(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	// Any body is ignored: owners always come from the chain.
	w, err := h.svc.ImportWallet(c.Request.Context(), sess, c.Param("address"))
	h.respond(c, http.StatusOK, w, err)
}

func (h *Handler) patchWallet(c *gin.Context) {
	sess, ok := h.session(c)
	var req struct {
		Name        *string           `json:"name"`
		Nickname    *string           `json:"nickname"`
		OwnerLabels map[string]string `json:"ownerLabels"`
	}
	if !ok || !h.bind(c, &req) {
		return
	}
	w, err := h.svc.PatchWallet(c.Request.Context(), sess, c.Param("address"), req.Name, req.Nickname, req.OwnerLabels)
	h.respond(c, http.StatusOK, w, err)
}

type labelBody struct {
	Label *string `json:"label"`
}

func (h *Handler) optionalLabel(c *gin.Context) (*string, bool) {
	var req labelBody
	if c.Request.ContentLength > 0 && !h.bind(c, &req) {
		return nil, false
	}
	return req.Label, true
}

func (h *Handler) createOwnerInvite(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	label, ok := h.optionalLabel(c)
	if !ok {
		return
	}
	inv, token, err := h.svc.CreateOwnerInvite(c.Request.Context(), sess, c.Param("address"), label)
	h.respond(c, http.StatusCreated, gin.H{"invite": inv, "token": token}, err)
}

func (h *Handler) listOwnerInvites(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	invites, err := h.svc.ListOwnerInvites(c.Request.Context(), sess, c.Param("address"))
	h.respond(c, http.StatusOK, gin.H{"invites": invites}, err)
}

func (h *Handler) revokeOwnerInvite(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	err := h.svc.RevokeOwnerInvite(c.Request.Context(), sess, c.Param("address"), c.Param("inviteId"))
	h.respond(c, http.StatusOK, gin.H{"revoked": true}, err)
}

// ── drafts and join ────────────────────────────────────────────────────────

func (h *Handler) createDraft(c *gin.Context) {
	sess, ok := h.session(c)
	var req struct {
		Name             string  `json:"name"`
		CreatorSignerKey string  `json:"creatorSignerKey"`
		CreatorLabel     *string `json:"creatorLabel"`
	}
	if !ok || !h.bind(c, &req) {
		return
	}
	d, err := h.svc.CreateDraft(c.Request.Context(), sess, req.Name, req.CreatorSignerKey, req.CreatorLabel)
	h.respond(c, http.StatusCreated, d, err)
}

func (h *Handler) listDrafts(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	drafts, err := h.svc.ListDrafts(c.Request.Context(), sess)
	h.respond(c, http.StatusOK, gin.H{"drafts": drafts}, err)
}

func (h *Handler) getDraft(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	d, err := h.svc.GetDraft(c.Request.Context(), sess, c.Param("id"))
	h.respond(c, http.StatusOK, d, err)
}

func (h *Handler) patchDraft(c *gin.Context) {
	sess, ok := h.session(c)
	var req struct {
		Name      *string `json:"name"`
		Threshold *int    `json:"threshold"`
	}
	if !ok || !h.bind(c, &req) {
		return
	}
	d, err := h.svc.PatchDraft(c.Request.Context(), sess, c.Param("id"), req.Name, req.Threshold)
	h.respond(c, http.StatusOK, d, err)
}

func (h *Handler) cancelDraft(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	d, err := h.svc.CancelDraft(c.Request.Context(), sess, c.Param("id"))
	h.respond(c, http.StatusOK, d, err)
}

func (h *Handler) removeDraftOwner(c *gin.Context) {
	sess, ok := h.session(c)
	var req struct {
		SignerKey string `json:"signerKey"`
	}
	if !ok || !h.bind(c, &req) {
		return
	}
	d, err := h.svc.RemoveDraftOwner(c.Request.Context(), sess, c.Param("id"), req.SignerKey)
	h.respond(c, http.StatusOK, d, err)
}

func (h *Handler) createDraftInvite(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	label, ok := h.optionalLabel(c)
	if !ok {
		return
	}
	inv, token, err := h.svc.CreateDraftInvite(c.Request.Context(), sess, c.Param("id"), label)
	h.respond(c, http.StatusCreated, gin.H{"invite": inv, "token": token}, err)
}

func (h *Handler) revokeDraftInvite(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	d, err := h.svc.RevokeDraftInvite(c.Request.Context(), sess, c.Param("id"), c.Param("inviteId"))
	h.respond(c, http.StatusOK, d, err)
}

func (h *Handler) lockDraft(c *gin.Context) {
	sess, ok := h.session(c)
	var req struct {
		Threshold  int      `json:"threshold"`
		SignerKeys []string `json:"signerKeys"`
	}
	if !ok || !h.bind(c, &req) {
		return
	}
	d, err := h.svc.LockDraft(c.Request.Context(), sess, c.Param("id"), req.Threshold, req.SignerKeys)
	h.respond(c, http.StatusOK, d, err)
}

func (h *Handler) unlockDraft(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	d, err := h.svc.UnlockDraft(c.Request.Context(), sess, c.Param("id"))
	h.respond(c, http.StatusOK, d, err)
}

func (h *Handler) deployDraft(c *gin.Context) {
	sess, ok := h.session(c)
	var req struct {
		ConfigHash string               `json:"configHash"`
		Signer     webapp.MsigSignerRef `json:"signer"`
		Proof      webapp.MsigProof     `json:"proof"`
	}
	if !ok || !h.bind(c, &req) {
		return
	}
	d, err := h.svc.DeployDraft(c.Request.Context(), sess, c.Param("id"), req.ConfigHash, req.Signer, req.Proof)
	h.respond(c, http.StatusOK, d, err)
}

func (h *Handler) joinPreview(c *gin.Context) {
	var req struct {
		Token string `json:"token"`
	}
	if !h.bind(c, &req) {
		return
	}
	p, err := h.svc.JoinPreview(c.Request.Context(), strings.TrimSpace(req.Token))
	h.respond(c, http.StatusOK, p, err)
}

func (h *Handler) join(c *gin.Context) {
	sess, ok := h.session(c)
	var req struct {
		Token  string               `json:"token"`
		Signer webapp.MsigSignerRef `json:"signer"`
		Label  *string              `json:"label"`
		Proof  webapp.MsigProof     `json:"proof"`
	}
	if !ok || !h.bind(c, &req) {
		return
	}
	r, err := h.svc.Join(c.Request.Context(), sess, strings.TrimSpace(req.Token), req.Signer, req.Label, req.Proof)
	h.respond(c, http.StatusOK, r, err)
}

// ── proposals ──────────────────────────────────────────────────────────────

func (h *Handler) createProposal(c *gin.Context) {
	sess, ok := h.session(c)
	var req struct {
		WalletAddress      string               `json:"walletAddress"`
		Operation          webapp.MsigOperation `json:"operation"`
		CreatedBy          string               `json:"createdBy"`
		ReplacesProposalID string               `json:"replacesProposalId"`
	}
	if !ok || !h.bind(c, &req) {
		return
	}
	p, err := h.svc.CreateProposal(c.Request.Context(), sess, req.WalletAddress, req.Operation, req.CreatedBy, req.ReplacesProposalID)
	h.respond(c, http.StatusCreated, p, err)
}

func (h *Handler) listProposals(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	props, next, err := h.svc.ListProposals(c.Request.Context(), sess, c.Query("wallet"), c.Query("status"), c.Query("cursor"))
	var cursor any
	if next != "" {
		cursor = next
	}
	h.respond(c, http.StatusOK, gin.H{"proposals": props, "nextCursor": cursor}, err)
}

func (h *Handler) getProposal(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	p, err := h.svc.GetProposal(c.Request.Context(), sess, c.Param("id"))
	h.respond(c, http.StatusOK, p, err)
}

func (h *Handler) approve(c *gin.Context) {
	var req webapp.MsigApprovalInput
	if !h.bind(c, &req) {
		return
	}
	p, err := h.svc.Approve(c.Request.Context(), c.Param("id"), req)
	h.respond(c, http.StatusOK, p, err)
}

type signerKeyBody struct {
	SignerKey string `json:"signerKey"`
}

func (h *Handler) delegatedEntry(c *gin.Context) {
	var req signerKeyBody
	if !h.bind(c, &req) {
		return
	}
	entry, preimage, err := h.svc.DelegatedEntry(c.Request.Context(), c.Param("id"), req.SignerKey)
	h.respond(c, http.StatusOK, gin.H{"entryXdr": entry, "preimageXdr": preimage}, err)
}

func (h *Handler) reject(c *gin.Context) {
	sess, ok := h.session(c)
	var req signerKeyBody
	if !ok || !h.bind(c, &req) {
		return
	}
	p, err := h.svc.Reject(c.Request.Context(), sess, c.Param("id"), req.SignerKey)
	h.respond(c, http.StatusOK, p, err)
}

func (h *Handler) cancel(c *gin.Context) {
	sess, ok := h.session(c)
	var req signerKeyBody
	if !ok || !h.bind(c, &req) {
		return
	}
	p, err := h.svc.Cancel(c.Request.Context(), sess, c.Param("id"), req.SignerKey)
	h.respond(c, http.StatusOK, p, err)
}

func (h *Handler) submit(c *gin.Context) {
	sess, ok := h.session(c)
	if !ok {
		return
	}
	p, err := h.svc.Submit(c.Request.Context(), sess, c.Param("id"))
	h.respond(c, http.StatusOK, p, err)
}

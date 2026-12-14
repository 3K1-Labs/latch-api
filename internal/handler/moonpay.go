package handler

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/latch/backend/internal/deploynet"
	"github.com/latch/backend/internal/httpx"
	"github.com/latch/backend/internal/metrics"
	"github.com/latch/backend/internal/middleware"
	"github.com/latch/backend/internal/service"
	"github.com/latch/backend/internal/service/webapp"
)

// MoonPayHandler hands out signed MoonPay buy URLs. Signing needs MoonPay's
// secret key, so clients cannot build these URLs themselves.
type MoonPayHandler struct {
	widgetSvc moonPayWidgetService
	auditSvc  auditService
}

func NewMoonPayHandler(widgetSvc moonPayWidgetService, auditSvc auditService) *MoonPayHandler {
	return &MoonPayHandler{widgetSvc: widgetSvc, auditSvc: auditSvc}
}

type createMoonPayWidgetURLRequest struct {
	SmartAccountAddress string `json:"smart_account_address" binding:"required"`
	// Network is optional and only checked against the deployment's.
	Network string `json:"network" example:"testnet"`
	// FiatAmount is optional. When set, the customer cannot change it in the
	// widget; when omitted, they enter it there.
	FiatAmount string `json:"fiat_amount" binding:"max=20" example:"50"`
	// FiatCode is the ISO 4217 code FiatAmount is in. Required with FiatAmount.
	FiatCode string `json:"fiat_code" binding:"required_with=FiatAmount,omitempty,len=3,alpha" example:"USD"`
}

// CreateWidgetURL godoc
// @Summary      Create a signed MoonPay buy URL
// @Description  Mints a funding intent for one of the caller's smart accounts and returns a
// @Description  signed MoonPay URL that buys XLM into it. Open widget_url unchanged (any edit
// @Description  breaks the signature) and straight away: it is tied to the caller's current IP.
// @Description  Not idempotent — every call mints a new intent.
// @Tags         on-ramp
// @Accept       json
// @Produce      json
// @Param        body body createMoonPayWidgetURLRequest true "Smart account and optional amount"
// @Success      201 {object} moonPayWidgetDataResponse
// @Failure      400 {object} apiErrorResponse
// @Failure      401 {object} apiErrorResponse
// @Failure      429 {object} apiErrorResponse
// @Failure      500 {object} apiErrorResponse
// @Failure      503 {object} apiErrorResponse
// @Security     BearerAuth
// @Router       /v1/on-ramp/moonpay/widget-url [post]
func (h *MoonPayHandler) CreateWidgetURL(c *gin.Context) {
	ctx := c.Request.Context()
	userID := middleware.UserIDFromContext(ctx)

	var req createMoonPayWidgetURLRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrValidation, "invalid request body")
		return
	}

	widget, err := h.widgetSvc.CreateWidgetURL(ctx, webapp.MoonPayWidgetInput{
		UserID:              userID,
		Scope:               middleware.ScopeFromContext(ctx),
		ClientIP:            c.ClientIP(),
		SmartAccountAddress: req.SmartAccountAddress,
		Network:             req.Network,
		FiatAmount:          req.FiatAmount,
		FiatCode:            req.FiatCode,
	})
	if err != nil {
		metrics.OnRampSessionsTotal.WithLabelValues(webapp.OnRampProviderMoonPay, "error").Inc()
		failMoonPayWidget(c, userID, err)
		return
	}
	metrics.OnRampSessionsTotal.WithLabelValues(webapp.OnRampProviderMoonPay, "success").Inc()

	h.auditSvc.Log(ctx, userID, string(service.ActionFundingIntentCreated), c.ClientIP(), c.Request.UserAgent(), map[string]any{
		"smart_account": req.SmartAccountAddress,
		"memo_id":       widget.Intent.MemoID,
		"provider":      webapp.OnRampProviderMoonPay,
	})

	httpx.Success(c, http.StatusCreated, moonPayWidgetResponse{
		WidgetURL:   widget.URL,
		IntentID:    widget.Intent.IntentID,
		MemoID:      widget.Intent.MemoID,
		PoolAddress: widget.Intent.PoolAddress,
		ExpiresAt:   widget.Intent.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

func failMoonPayWidget(c *gin.Context, userID string, err error) {
	switch {
	case errors.Is(err, webapp.ErrOnRampInvalidFiatAmount):
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrValidation, "fiat_amount must be a positive number")
	case errors.Is(err, service.ErrValidation):
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrValidation, "smart_account_address is not registered to the caller")
	case errors.Is(err, service.ErrInvalidNetwork):
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrValidation, "network must be testnet or mainnet")
	case errors.Is(err, deploynet.ErrMismatch):
		httpx.Fail(c, http.StatusBadRequest, httpx.ErrNetworkMismatch, "network is not served by this deployment")
	case errors.Is(err, webapp.ErrMoonPayUnavailable), errors.Is(err, service.ErrRelayerNotConfigured):
		slog.Error("create moonpay widget url: not configured", "userID", userID, "err", err)
		httpx.Fail(c, http.StatusServiceUnavailable, httpx.ErrInternal, "funding is temporarily unavailable")
	case errors.Is(err, service.ErrRelayerUnavailable):
		slog.Error("create moonpay widget url: relayer unavailable", "userID", userID, "err", err)
		httpx.Fail(c, http.StatusServiceUnavailable, httpx.ErrBadGateway, "funding is temporarily unavailable, please retry")
	default:
		slog.Error("create moonpay widget url", "userID", userID, "err", err)
		httpx.Fail(c, http.StatusInternalServerError, httpx.ErrInternal, "internal error")
	}
}

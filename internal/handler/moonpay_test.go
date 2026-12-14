package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/latch/backend/internal/deploynet"
	"github.com/latch/backend/internal/service"
	"github.com/latch/backend/internal/service/webapp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubMoonPayWidget struct {
	in     *webapp.MoonPayWidgetInput
	result webapp.MoonPayWidget
	err    error
}

func (s *stubMoonPayWidget) CreateWidgetURL(_ context.Context, in webapp.MoonPayWidgetInput) (webapp.MoonPayWidget, error) {
	s.in = &in
	return s.result, s.err
}

func postMoonPayWidget(svc *stubMoonPayWidget, body map[string]any) *httptest.ResponseRecorder {
	r := gin.New()
	r.POST("/w", NewMoonPayHandler(svc, &stubAudit{}).CreateWidgetURL)
	req := withUserID(httptest.NewRequest(http.MethodPost, "/w", postJSONBody(body)), "uid")
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.7:4000"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestMoonPayWidgetURL_Success(t *testing.T) {
	svc := &stubMoonPayWidget{result: webapp.MoonPayWidget{
		URL: "https://buy.moonpay.com?a=1&signature=x",
		Intent: service.Intent{
			IntentID: "i1", MemoID: "42", PoolAddress: "GPOOL",
			ExpiresAt: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC),
		},
	}}
	w := postMoonPayWidget(svc, map[string]any{
		"smart_account_address": testContractAddr, "network": "testnet",
		"fiat_amount": "50", "fiat_code": "USD",
		"user_id": "someone-else", "client_ip": "198.51.100.1", // ignored
	})
	require.Equal(t, http.StatusCreated, w.Code)

	var resp struct{ Data map[string]string }
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, map[string]string{
		"widget_url": "https://buy.moonpay.com?a=1&signature=x", "intent_id": "i1", "memo_id": "42",
		"pool_address": "GPOOL", "expires_at": "2026-12-21T00:00:00Z",
	}, resp.Data)
	assert.Equal(t, webapp.MoonPayWidgetInput{
		UserID: "uid", ClientIP: "203.0.113.7", SmartAccountAddress: testContractAddr,
		Network: "testnet", FiatAmount: "50", FiatCode: "USD",
	}, *svc.in)
}

func TestMoonPayWidgetURL_InvalidBody(t *testing.T) {
	tests := map[string]map[string]any{
		"missing address":     {},
		"amount without code": {"smart_account_address": testContractAddr, "fiat_amount": "50"},
		"bad code":            {"smart_account_address": testContractAddr, "fiat_code": "dollars"},
		"oversized amount":    {"smart_account_address": testContractAddr, "fiat_amount": "100000000000000000000", "fiat_code": "USD"},
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			svc := &stubMoonPayWidget{}
			assert.Equal(t, http.StatusBadRequest, postMoonPayWidget(svc, body).Code)
			assert.Nil(t, svc.in)
		})
	}
}

func TestMoonPayWidgetURL_Errors(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"bad amount", webapp.ErrOnRampInvalidFiatAmount, 400, "VALIDATION_ERROR"},
		{"not the owner", service.ErrValidation, 400, "VALIDATION_ERROR"},
		{"unknown network", service.ErrInvalidNetwork, 400, "VALIDATION_ERROR"},
		{"other network", deploynet.ErrMismatch, 400, "NETWORK_MISMATCH"},
		{"keys unusable", webapp.ErrMoonPayUnavailable, 503, "INTERNAL_ERROR"},
		{"relayer not configured", service.ErrRelayerNotConfigured, 503, "INTERNAL_ERROR"},
		{"relayer down", service.ErrRelayerUnavailable, 503, "BAD_GATEWAY"},
		{"anything else", errGeneric, 500, "INTERNAL_ERROR"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := postMoonPayWidget(&stubMoonPayWidget{err: fmt.Errorf("secret detail: %w", tc.err)},
				map[string]any{"smart_account_address": testContractAddr})
			assert.Equal(t, tc.status, w.Code)
			assert.Contains(t, w.Body.String(), tc.code)
			assert.NotContains(t, w.Body.String(), "secret detail")
		})
	}
}

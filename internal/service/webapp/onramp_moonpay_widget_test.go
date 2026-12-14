package webapp

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/latch/backend/internal/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubIntentMinter struct {
	calls                           int
	userID, scope, address, network string
	opts                            service.FundingIntentOptions
	err                             error
}

func (s *stubIntentMinter) CreateFundingIntent(_ context.Context, userID, scope, address, network string, opts service.FundingIntentOptions) (service.Intent, error) {
	s.calls++
	s.userID, s.scope, s.address, s.network, s.opts = userID, scope, address, network, opts
	if s.err != nil {
		return service.Intent{}, s.err
	}
	return service.Intent{IntentID: "intent-1", MemoID: "17540123456789", PoolAddress: "GPOOL"}, nil
}

func testnetWidgetService(m *stubIntentMinter) *MoonPayWidgetService {
	return NewMoonPayWidgetService(m, 7*24*time.Hour, "testnet", "sk_test_secret", "pk_test_pub", "")
}

func widgetInput() MoonPayWidgetInput {
	return MoonPayWidgetInput{
		UserID: "user-1", Scope: "wallet", ClientIP: "203.0.113.7",
		SmartAccountAddress: "CACCOUNT", Network: "testnet", FiatAmount: "50", FiatCode: "USD",
	}
}

// The vector MoonPay publishes for checking an implementation:
// https://dev.moonpay.com/widget/on-ramp/customization/url-signing
func TestMoonPayHMAC_PublishedVector(t *testing.T) {
	got := moonPayHMAC("sk_test_DocsVector00",
		"?apiKey=pk_test_DocsVector00&currencyCode=eth&walletAddress=0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe")
	assert.Equal(t, "oIJxSghyzll/BLhUFdQZhkxf7DAS8REFaWr/ibO+K8Q=", got)
}

func TestMoonPayIPHash(t *testing.T) {
	const testKey, liveKey = "sk_test_a", "sk_live_a"
	tests := []struct {
		name, key, ip string
		wantHashOf    string // canonical IP; empty means no hash
		wantErr       bool
	}{
		{"ipv4", testKey, "203.0.113.7", "203.0.113.7", false},
		{"ipv4-mapped ipv6 is unmapped", testKey, "::ffff:203.0.113.7", "203.0.113.7", false},
		{"ipv6 is compressed and lowercased", testKey, "2001:0DB8:0:0:0:0:0:1", "2001:db8::1", false},
		{"sandbox omits loopback", testKey, "127.0.0.1", "", false},
		{"sandbox omits private", testKey, "192.168.1.4", "", false},
		{"live never omits", liveKey, "192.168.1.4", "192.168.1.4", false},
		{"not an ip", testKey, "", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := moonPayIPHash(tc.key, tc.ip)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			if tc.wantHashOf == "" {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, moonPayHMAC(tc.key, tc.wantHashOf), got)
		})
	}
}

func TestMoonPayWidget_SignedURL(t *testing.T) {
	m := &stubIntentMinter{}
	got, err := testnetWidgetService(m).CreateWidgetURL(context.Background(), widgetInput())
	require.NoError(t, err)

	u, err := url.Parse(got.URL)
	require.NoError(t, err)
	assert.Equal(t, "buy-sandbox.moonpay.com", u.Host)
	q := u.Query()
	for key, want := range map[string]string{
		"apiKey":                "pk_test_pub",
		"currencyCode":          "xlm",
		"walletAddress":         "GPOOL",
		"walletAddressTag":      "17540123456789",
		"baseCurrencyCode":      "usd",
		"baseCurrencyAmount":    "50",
		"lockAmount":            "true",
		"externalCustomerId":    "user-1",
		"externalTransactionId": "intent-1",
		"allowedIpAddress":      moonPayHMAC("sk_test_secret", "203.0.113.7"),
	} {
		assert.Equal(t, want, q.Get(key), key)
	}

	// The signature is last and covers everything before it, IP hash included.
	unsigned, sig, ok := strings.Cut(u.RawQuery, "&signature=")
	require.True(t, ok)
	assert.NotContains(t, sig, "&")
	assert.Contains(t, unsigned, "allowedIpAddress=")
	assert.Equal(t, moonPayHMAC("sk_test_secret", "?"+unsigned), q.Get("signature"))
	assert.NotContains(t, got.URL, "sk_test_secret")

	// Ownership is checked against the caller, and the TTL covers bank transfers.
	assert.Equal(t, []string{"user-1", "wallet", "CACCOUNT", "testnet"}, []string{m.userID, m.scope, m.address, m.network})
	assert.Equal(t, 7*24*60*60, m.opts.ExpiresIn)
	assert.Empty(t, m.opts.ExternalID, "reserved for MoonPay's transaction ID")
}

func TestMoonPayWidget_AmountIsOptional(t *testing.T) {
	in := widgetInput()
	in.FiatAmount, in.FiatCode = "", ""
	got, err := testnetWidgetService(&stubIntentMinter{}).CreateWidgetURL(context.Background(), in)
	require.NoError(t, err)

	u, err := url.Parse(got.URL)
	require.NoError(t, err)
	for _, key := range []string{"baseCurrencyCode", "baseCurrencyAmount", "lockAmount"} {
		assert.False(t, u.Query().Has(key), key)
	}
}

func TestMoonPayWidget_InvalidAmountMintsNothing(t *testing.T) {
	for _, amount := range []string{"0", "-5", "abc", "1e3", "NaN", "5&walletAddress=GEVIL"} {
		t.Run(amount, func(t *testing.T) {
			m := &stubIntentMinter{}
			in := widgetInput()
			in.FiatAmount = amount
			_, err := testnetWidgetService(m).CreateWidgetURL(context.Background(), in)
			require.ErrorIs(t, err, ErrOnRampInvalidFiatAmount)
			assert.Zero(t, m.calls)
		})
	}
}

func TestMoonPayWidget_KeysMustMatchNetwork(t *testing.T) {
	tests := []struct {
		name, network, secret, publishable string
		ok                                 bool
	}{
		{"testnet with test keys", "testnet", "sk_test_a", "pk_test_a", true},
		{"mainnet with live keys", "mainnet", "sk_live_a", "pk_live_a", true},
		{"testnet with live keys", "testnet", "sk_live_a", "pk_live_a", false},
		{"mainnet with test keys", "mainnet", "sk_test_a", "pk_test_a", false},
		{"mixed keys", "mainnet", "sk_live_a", "pk_test_a", false},
		{"no secret key", "testnet", "", "pk_test_a", false},
		{"no publishable key", "testnet", "sk_test_a", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := &stubIntentMinter{}
			s := NewMoonPayWidgetService(m, time.Hour, tc.network, tc.secret, tc.publishable, "")
			got, err := s.CreateWidgetURL(context.Background(), widgetInput())
			if !tc.ok {
				require.ErrorIs(t, err, ErrMoonPayUnavailable)
				assert.Zero(t, m.calls)
				return
			}
			require.NoError(t, err)
			wantHost := "https://buy.moonpay.com?"
			if tc.network == "testnet" {
				wantHost = "https://buy-sandbox.moonpay.com?"
			}
			assert.True(t, strings.HasPrefix(got.URL, wantHost), got.URL)
		})
	}
}

func TestMoonPayWidget_PropagatesFailures(t *testing.T) {
	want := errors.New("boom")
	_, err := testnetWidgetService(&stubIntentMinter{err: want}).CreateWidgetURL(context.Background(), widgetInput())
	require.ErrorIs(t, err, want)

	m := &stubIntentMinter{}
	in := widgetInput()
	in.ClientIP = "not-an-ip"
	_, err = testnetWidgetService(m).CreateWidgetURL(context.Background(), in)
	require.Error(t, err)
	assert.Zero(t, m.calls)
}

func TestMoonPayWidget_BuyURLOverride(t *testing.T) {
	s := NewMoonPayWidgetService(&stubIntentMinter{}, time.Hour, "testnet", "sk_test_a", "pk_test_a", "http://widget.test/")
	got, err := s.CreateWidgetURL(context.Background(), widgetInput())
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(got.URL, "http://widget.test?"), got.URL)
}

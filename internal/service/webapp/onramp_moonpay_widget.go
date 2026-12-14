package webapp

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/latch/backend/internal/deploynet"
	"github.com/latch/backend/internal/service"
)

// ErrMoonPayUnavailable means this deployment's MoonPay keys are missing,
// malformed, or for the wrong environment. Nothing the caller sent is at fault.
var ErrMoonPayUnavailable = errors.New("moonpay is not available on this deployment")

// fundingIntentMinter checks that the caller owns the smart account, then mints
// a latch-relayer funding intent for it. Satisfied by *service.AccountService.
type fundingIntentMinter interface {
	CreateFundingIntent(ctx context.Context, userID, scope, smartAccountAddress, network string, opts service.FundingIntentOptions) (service.Intent, error)
}

// MoonPayWidgetService builds signed MoonPay buy URLs for the /v1 clients
// (mobile and the extension). OnRampService is the web app's equivalent: it
// differs in storing a webapp on-ramp row and in trusting the destination
// address it is given.
type MoonPayWidgetService struct {
	intents        fundingIntentMinter
	intentTTL      time.Duration
	network        string
	secretKey      string
	publishableKey string
	buyURLOverride string
}

func NewMoonPayWidgetService(intents fundingIntentMinter, intentTTL time.Duration, network, secretKey, publishableKey, buyURLOverride string) *MoonPayWidgetService {
	return &MoonPayWidgetService{
		intents:        intents,
		intentTTL:      intentTTL,
		network:        network,
		secretKey:      secretKey,
		publishableKey: publishableKey,
		buyURLOverride: buyURLOverride,
	}
}

// MoonPayWidgetInput is a request for a signed buy URL. UserID, Scope and
// ClientIP come from the authenticated request, never from its body.
type MoonPayWidgetInput struct {
	UserID              string
	Scope               string
	ClientIP            string
	SmartAccountAddress string
	Network             string
	// FiatAmount is optional. When set it is locked in the widget; when empty
	// the customer enters it there.
	FiatAmount string
	// FiatCode is optional; empty lets MoonPay pick from the customer's region.
	FiatCode string
}

// MoonPayWidget is a signed buy URL and the funding intent it pays into.
type MoonPayWidget struct {
	URL    string
	Intent service.Intent
}

// CreateWidgetURL mints a funding intent for the caller's smart account and
// returns a MoonPay URL that pays into it. The client must open the URL
// unchanged: any edit invalidates the signature.
//
// The relayer's intent ID doubles as MoonPay's externalTransactionId. The
// intent's own external_id is left unset because the relayer binds it once,
// and that slot is for MoonPay's transaction ID, which does not exist yet.
func (s *MoonPayWidgetService) CreateWidgetURL(ctx context.Context, in MoonPayWidgetInput) (MoonPayWidget, error) {
	if err := s.checkKeys(); err != nil {
		return MoonPayWidget{}, fmt.Errorf("%w: %w", ErrMoonPayUnavailable, err)
	}
	if in.FiatAmount != "" {
		amount, err := strconv.ParseFloat(in.FiatAmount, 64)
		if err != nil || amount <= 0 || !onRampFiatAmountPattern.MatchString(in.FiatAmount) {
			return MoonPayWidget{}, ErrOnRampInvalidFiatAmount
		}
	}
	ipHash, err := moonPayIPHash(s.secretKey, in.ClientIP)
	if err != nil {
		return MoonPayWidget{}, err
	}

	intent, err := s.intents.CreateFundingIntent(ctx, in.UserID, in.Scope, in.SmartAccountAddress, in.Network,
		service.FundingIntentOptions{ExpiresIn: int(s.intentTTL.Seconds())})
	if err != nil {
		return MoonPayWidget{}, fmt.Errorf("mint funding intent: %w", err)
	}

	base := strings.TrimRight(s.buyURLOverride, "/")
	if base == "" {
		base = moonPayWidgetBuyBaseURL(s.secretKey)
	}
	return MoonPayWidget{
		URL: buildSignedMoonPayWidgetBuyURL(base, s.secretKey, s.publishableKey, moonPayWidgetBuyURLParams{
			PoolAddress:           intent.PoolAddress,
			MemoID:                intent.MemoID,
			FiatAmount:            in.FiatAmount,
			FiatCode:              in.FiatCode,
			ExternalCustomerID:    in.UserID,
			ExternalTransactionID: intent.IntentID,
			LockAmount:            in.FiatAmount != "",
			AllowedIPHash:         ipHash,
		}),
		Intent: intent,
	}, nil
}

// checkKeys requires live keys on mainnet and test keys on testnet. The pool
// address exists on both networks but each relayer watches only one, so a live
// key on a testnet deployment would take real money for a deposit that is never
// credited.
func (s *MoonPayWidgetService) checkKeys() error {
	if err := validateMoonPaySecretKey(s.secretKey); err != nil {
		return err
	}
	if err := validateMoonPayPublishableKey(s.publishableKey); err != nil {
		return err
	}
	mainnet := s.network == deploynet.Mainnet
	if strings.HasPrefix(s.secretKey, "sk_live_") != mainnet || strings.HasPrefix(s.publishableKey, "pk_live_") != mainnet {
		return fmt.Errorf("moonpay keys do not match the %s network", s.network)
	}
	return nil
}

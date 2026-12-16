package handler

import (
	"context"
	"time"

	"github.com/latch/backend/internal/service"
	"github.com/latch/backend/internal/service/webapp"
	"github.com/stellar/go-stellar-sdk/xdr"
)

type authService interface {
	UpsertUser(ctx context.Context, email string) (string, error)
	VerifyEmail(ctx context.Context, email string) (string, error)
	GetVerifiedUserByEmail(ctx context.Context, email string) (string, error)
	GetUserByEmail(ctx context.Context, email string) (string, error)
	IssueTokenPair(ctx context.Context, userID string) (string, string, error)
	RotateRefreshToken(ctx context.Context, rawToken string) (string, string, string, error)
	RevokeRefreshToken(ctx context.Context, rawToken string) error
	IssueRecoveryToken(userID string, ttl time.Duration) (string, error)
	AccessTTL() time.Duration
}

type otpService interface {
	Generate(ctx context.Context, email string) (string, error)
	Verify(ctx context.Context, email, code string) (bool, error)
}

type walletAuthService interface {
	Challenge(ctx context.Context, wallet, keyType, network string) (nonce string, expiresIn int, resolvedNetwork string, err error)
	SignIn(ctx context.Context, in service.WalletSignInInput) (string, string, error)
	AccessTTL() int
}

type emailService interface {
	SendOTP(to, otp string) error
	SendRecoveryOTP(to, otp string) error
}

type auditService interface {
	Log(ctx context.Context, userID, action, ipAddr, userAgent string, metadata map[string]any)
}

type backupService interface {
	StoreClientEncrypted(ctx context.Context, userID, clientBlob string) error
	Exists(ctx context.Context, userID string) (bool, error)
	GetClientBlob(ctx context.Context, userID string) (string, error)
}

type accountService interface {
	Register(ctx context.Context, userID, smartAccountAddress string) error
	List(ctx context.Context, userID string) ([]service.AccountRegistration, error)
	CreateFundingIntent(ctx context.Context, userID, scope, smartAccountAddress, network string, opts service.FundingIntentOptions) (service.Intent, error)
	GetFundingStatus(ctx context.Context, userID, scope, memoID, network string) (service.DepositStatus, error)
}

// moonPayWidgetService builds signed MoonPay buy URLs for a caller's own smart
// account.
type moonPayWidgetService interface {
	CreateWidgetURL(ctx context.Context, in webapp.MoonPayWidgetInput) (webapp.MoonPayWidget, error)
}

// smartAccountDeployService is the subset of *webapp.SmartAccountService the
// mobile deploy routes need. The bundler keypair that pays for and signs these
// deployments lives server-side; latch-mobile used to hold it in
// EXPO_PUBLIC_BUNDLER_SECRET, which shipped inside the app bundle.
type smartAccountDeployService interface {
	DeployByPublicKey(ctx context.Context, publicKeyHex string) (address string, alreadyDeployed bool, err error)
	DeployByKeyData(ctx context.Context, keyDataHex string) (address string, alreadyDeployed bool, err error)
	DeployDelegated(ctx context.Context, gAddress string) (address string, alreadyDeployed bool, err error)
	DeployMultisig(ctx context.Context, signers []webapp.MultisigSignerInit, threshold uint32, salt []byte) (address string, alreadyDeployed bool, err error)
}

// transactionRelayService is the submit tail of *webapp.TransactionService:
// rebuild the caller's invocation with the bundler as fee-paying source,
// re-simulate in enforcing mode, sign and submit.
type transactionRelayService interface {
	// SubmitBatchAuthEntries handles one operation identically to the
	// single-op path, and additionally allows the small same-contract batches
	// device pairing needs to land atomically.
	SubmitBatchAuthEntries(ctx context.Context, txXdrB64 string, entries []xdr.SorobanAuthorizationEntry) (webapp.SubmitResult, error)
	BundlerAddress() string
	// IsSponsoredRuleChange reports a sponsored rule change, which the
	// contract allowlist can't name (it invokes the user's own wallet).
	IsSponsoredRuleChange(txXdrB64 string) bool
}

// bundlerPolicyService bounds which contracts the bundler will pay to invoke.
type bundlerPolicyService interface {
	CheckEnvelope(txXdrB64 string) error
}

// deployProofService proves a deploy caller holds the key it wants deployed.
// Deployment is bundler-funded and cannot require a wallet-scope session — a
// passkey account has no on-chain signer to verify against until it exists.
type deployProofService interface {
	Challenge(ctx context.Context, keyRef, keyType, network string) (nonceHex string, ttl time.Duration, err error)
	Verify(ctx context.Context, in service.DeployProofInput) error
}

// passkeyCredentialRegisterService records which smart account a passkey
// deployed, keyed by that passkey's own WebAuthn credential ID, so a device
// that only has the (synced) passkey — no local state, no session — can later
// recover the wallet's address and label instead of the user pasting them in.
// Register is called once, right after a successful passkey deploy;
// Deregister after a confirmed on-chain remove_signer for a backup signer
// (see backupSignerConfirmService).
type passkeyCredentialRegisterService interface {
	Register(ctx context.Context, keyDataHex, smartAccountAddress, label string, seq int32) error
	Deregister(ctx context.Context, keyDataHex string) error
}

// backupSignerConfirmService is the subset of *webapp.TransactionService the
// mobile backup-signer confirm routes need: independently re-fetch a
// submitted transaction by hash and verify it actually invoked
// add_signer/remove_signer with the expected arguments before trusting its
// return value. Shared with the web extension's backup-signer work — mobile
// and the webapp reuse the exact same TransactionService instance (see
// cmd/server/main.go), so this interface just narrows what this package
// needs from it.
type backupSignerConfirmService interface {
	ConfirmAddSigner(ctx context.Context, in webapp.ConfirmAddSignerInput) (signerID uint32, err error)
	ConfirmRemoveSigner(ctx context.Context, in webapp.ConfirmRemoveSignerInput) error
}

// passkeyCredentialLookupService resolves a WebAuthn credential ID to the
// smart account it deployed, after verifying the caller holds that passkey.
// Unlike deployProofService, Challenge takes no key reference: the caller
// doesn't know which credential will answer until the OS ceremony returns one.
type passkeyCredentialLookupService interface {
	Challenge(ctx context.Context) (nonceHex string, ttl time.Duration, err error)
	Lookup(ctx context.Context, credentialID, nonceHex string, authenticatorData, clientDataJSON, signature []byte) (service.PasskeyCredential, error)
}

type cosignService interface {
	Create(ctx context.Context, in service.CreateCosignInput) (service.CosignRequest, error)
	List(ctx context.Context, queueIndex string) ([]service.CosignRequest, error)
	Get(ctx context.Context, id string) (service.CosignRequest, error)
	AddSignature(ctx context.Context, id, blindSignerID, authEntryXDR string) (service.CosignRequest, error)
	MarkSubmitted(ctx context.Context, id, txHash string) error
	Cancel(ctx context.Context, id string) error
}

type wckBundleService interface {
	Store(ctx context.Context, pickupKey, bundle, uploader string) (service.WCKBundle, error)
	Get(ctx context.Context, pickupKey string) (service.WCKBundle, error)
}

type pushTokenService interface {
	Replace(ctx context.Context, token string, regs []service.PushRegistration) error
	Delete(ctx context.Context, token string) error
	TokensForQueue(ctx context.Context, queueIndex, excludeBlindSignerID string) ([]string, error)
}

type membershipService interface {
	Announce(ctx context.Context, walletRef string, memberBlindIDs []string, announcer string) error
	List(ctx context.Context, memberBlindID string) ([]service.WalletMembership, error)
}

type pushNotifier interface {
	NotifyCosignUpdated(ctx context.Context, tokens []string, queueIndex string) error
}

type notificationService interface {
	Notify(ctx context.Context, userID, scope string, rec service.NotificationRecord) error
	List(ctx context.Context, userID, scope, cursor string, limit int) ([]service.Notification, string, error)
	UnreadCount(ctx context.Context, userID, scope string) (int, error)
	MarkRead(ctx context.Context, userID, scope, notificationID string) error
	MarkAllRead(ctx context.Context, userID, scope string) error
}

type pushDeviceService interface {
	Register(ctx context.Context, userID, scope, token, platform string) error
	Delete(ctx context.Context, userID, scope, token string) error
}

type priceService interface {
	GetPrices(ctx context.Context, tokens []string, currency string) map[string]*service.PriceData
}

type stellarPriceService interface {
	LookupUSD(ctx context.Context, assets []service.AssetIdentity) (map[string]*service.StellarPriceData, error)
}

type historyService interface {
	GetHistory(ctx context.Context, params service.HistoryParams) ([]service.Transaction, error)
}

type sorobanService interface {
	SimulateTransaction(ctx context.Context, rpcURL, txXDR string, resourceConfig service.RPCResourceConfig) (*service.SimulateResult, error)
	SendTransaction(ctx context.Context, rpcURL, txXDR string) (*service.SendTxResult, error)
	GetTransaction(ctx context.Context, rpcURL, hash string) (*service.GetTxResult, error)
}

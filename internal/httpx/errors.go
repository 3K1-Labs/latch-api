package httpx

// ErrorCode is a stable, machine-readable identifier returned in every error response.
// Never rename or remove a code once it has been shipped — clients branch on these strings.
type ErrorCode string

const (
	// ErrValidation is for missing or malformed request fields (HTTP 400).
	ErrValidation ErrorCode = "VALIDATION_ERROR"

	// ErrUnauthorized is for authentication failures and expired tokens (HTTP 401).
	ErrUnauthorized ErrorCode = "UNAUTHORIZED"

	// ErrNotFound is for resources that do not exist (HTTP 404).
	ErrNotFound ErrorCode = "NOT_FOUND"

	// ErrRateLimited is for callers that exceed the allowed request rate (HTTP 429).
	ErrRateLimited ErrorCode = "RATE_LIMITED"

	// ErrConflict is for writes that collide with state owned by another
	// principal (e.g. replacing a WCK bundle uploaded by someone else) (HTTP 409).
	ErrConflict ErrorCode = "CONFLICT"

	// ErrInternal is for unexpected server-side failures (HTTP 500).
	ErrInternal ErrorCode = "INTERNAL_ERROR"

	// ErrBadGateway is for failures in upstream dependencies (Soroban RPC, Horizon) (HTTP 502).
	ErrBadGateway ErrorCode = "BAD_GATEWAY"

	// ErrSignerIndexFailed is for add-signer confirm calls where the on-chain
	// call already succeeded but writing the recovery index failed — the
	// client must retry this same confirm call, not the chain call (HTTP 500).
	ErrSignerIndexFailed ErrorCode = "SIGNER_INDEX_FAILED"

	// ErrNetworkMismatch is for requests that name a Stellar network other
	// than the one this deployment serves (HTTP 400). See
	// docs/network-per-deployment.md.
	ErrNetworkMismatch ErrorCode = "NETWORK_MISMATCH"

	// ErrInsufficientFeeBalance: the wallet holds too little XLM or USDC to
	// pay a user-paid transaction's network fee.
	ErrInsufficientFeeBalance ErrorCode = "INSUFFICIENT_FEE_BALANCE"

	// ErrFeeQuoteStale: the signed maximum fee no longer covers the network
	// fee, or the wallet changed since the build — rebuild and sign again.
	ErrFeeQuoteStale ErrorCode = "FEE_QUOTE_STALE"

	// ErrFeeRuleNotFound: no context rule lets this signer authorize paying
	// the network fee.
	ErrFeeRuleNotFound ErrorCode = "FEE_RULE_NOT_FOUND"

	// ErrTooManyFailedTransactions: too many of the wallet's user-paid
	// transactions failed on-chain recently.
	ErrTooManyFailedTransactions ErrorCode = "TOO_MANY_FAILED_TRANSACTIONS"

	// ErrPolicyNotAvailable: the policy contract this needs is not configured on this deployment.
	ErrPolicyNotAvailable ErrorCode = "POLICY_NOT_AVAILABLE"

	// ErrNoUsableRule: the caller's signer is not the sole signer of a live admin rule.
	ErrNoUsableRule ErrorCode = "NO_USABLE_RULE"

	// ErrContextRuleNotFound: the context rule is not live on the account.
	ErrContextRuleNotFound ErrorCode = "CONTEXT_RULE_NOT_FOUND"

	// ErrRuleNotManageable: the rule is not the kind this endpoint changes.
	ErrRuleNotManageable ErrorCode = "RULE_NOT_MANAGEABLE"

	// ErrTargetNotAllowed: a rule may not target this contract.
	ErrTargetNotAllowed ErrorCode = "TARGET_NOT_ALLOWED"

	// ErrRuleExpiryInvalid: the requested rule lifetime is outside the allowed range.
	ErrRuleExpiryInvalid ErrorCode = "RULE_EXPIRY_INVALID"

	// ErrRuleExists: a rule for this key and contract already exists with different settings.
	ErrRuleExists ErrorCode = "RULE_EXISTS"

	// ErrRuleIndexFailed: the change landed on chain but recording it failed; retry the confirm call.
	ErrRuleIndexFailed ErrorCode = "RULE_INDEX_FAILED"

	// ErrKeyMustPayOwnFees: the transaction is authorized by a session or allowance key, which Latch does not pay for.
	ErrKeyMustPayOwnFees ErrorCode = "KEY_MUST_PAY_OWN_FEES"
	// ErrRulesChanged: the account's rules changed since the transaction was built; rebuild it.
	ErrRulesChanged ErrorCode = "RULES_CHANGED"
	// ErrRuleLimitReached: the account holds the most rules, signers or policies its contract allows.
	ErrRuleLimitReached ErrorCode = "RULE_LIMIT_REACHED"
	// ErrRuleChangePending: the same rule was just built and may still be landing; confirm it or wait.
	ErrRuleChangePending ErrorCode = "RULE_CHANGE_PENDING"
)

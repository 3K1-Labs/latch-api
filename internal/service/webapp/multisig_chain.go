package webapp

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/stellar/go-stellar-sdk/strkey"
)

// Owner kinds, matching the spec's signer key prefixes (00-MULTISIG_SPEC §5).
const (
	OwnerKindWebauthn    = "webauthn"
	OwnerKindEd25519     = "ed25519"
	OwnerKindDelegated   = "delegated"
	OwnerKindUnsupported = "unsupported"
)

var (
	// ErrNotMultisig means the account has no live Default rule with a
	// threshold policy and at least two owners.
	ErrNotMultisig = errors.New("this account is not a multisig wallet")
	// ErrChainUnavailable wraps a failed chain read. It must never be
	// reported as "not an owner".
	ErrChainUnavailable = errors.New("the chain could not be read")
)

// MultisigOwner is one owner on a multisig wallet's Default rule, as read
// from chain.
type MultisigOwner struct {
	SignerKey       string // spec §5.2, e.g. "webauthn:<hex>"
	Kind            string // OwnerKind*
	VerifierAddress string // External signers
	KeyDataHex      string // webauthn: 65-byte key + credential id
	PublicKeyHex    string // ed25519
	GAddress        string // delegated
	CredentialID    string // webauthn, base64url
	SignerID        *uint32
}

// MultisigChainConfig is what the chain says about a multisig wallet.
type MultisigChainConfig struct {
	Address         string
	RuleID          uint32
	Threshold       uint32
	ThresholdPolicy string
	Owners          []MultisigOwner // sorted by SignerKey
	LatestLedger    uint32
}

// SignerKeys returns the owners' signer keys, sorted.
func (c MultisigChainConfig) SignerKeys() []string {
	keys := make([]string, len(c.Owners))
	for i, o := range c.Owners {
		keys[i] = o.SignerKey
	}
	return keys
}

// Owner returns the owner with signerKey, also matching an ed25519 key
// against the delegated form of the same public key (spec §5.3).
func (c MultisigChainConfig) Owner(signerKey string) (MultisigOwner, bool) {
	for _, o := range c.Owners {
		if o.SignerKey == signerKey || sameOwnerKey(o.SignerKey, signerKey) {
			return o, true
		}
	}
	return MultisigOwner{}, false
}

// OwnerByCredentialID finds a webauthn owner by its credential id.
func (c MultisigChainConfig) OwnerByCredentialID(credentialID string) (MultisigOwner, bool) {
	if credentialID == "" {
		return MultisigOwner{}, false
	}
	for _, o := range c.Owners {
		if o.Kind == OwnerKindWebauthn && o.CredentialID == credentialID {
			return o, true
		}
	}
	return MultisigOwner{}, false
}

// MultisigChainReader reads multisig wallets from chain. Every answer is a
// fresh read: nothing here trusts the database.
type MultisigChainReader struct {
	rules            *ContextRulesService
	webauthnVerifier string
	ed25519Verifier  string
}

func NewMultisigChainReader(rules *ContextRulesService, webauthnVerifier, ed25519Verifier string) *MultisigChainReader {
	return &MultisigChainReader{rules: rules, webauthnVerifier: webauthnVerifier, ed25519Verifier: ed25519Verifier}
}

// Read returns the wallet's Default rule owners and threshold.
func (r *MultisigChainReader) Read(ctx context.Context, account string) (MultisigChainConfig, error) {
	latestLedger, err := r.rules.soroban.GetLatestLedger(ctx, r.rules.rpcURL)
	latest := uint32(latestLedger) //nolint:gosec // ledger sequences fit in uint32
	if err != nil {
		return MultisigChainConfig{}, fmt.Errorf("%w: latest ledger: %v", ErrChainUnavailable, err)
	}
	var found *ContextRuleSummary
	var policy string
	_, err = r.rules.scanRules(ctx, account, func(rule ContextRuleSummary) (bool, error) {
		if !rule.IsDefault || rule.IsExpired(latest) {
			return false, nil
		}
		for _, p := range rule.Policies {
			if r.rules.registry.Kind(p) == PolicyThreshold {
				rc := rule
				found, policy = &rc, p
				return true, nil
			}
		}
		return false, nil
	})
	if err != nil {
		return MultisigChainConfig{}, fmt.Errorf("%w: rules: %v", ErrChainUnavailable, err)
	}
	if found == nil || len(found.Signers) < minAccountSigners {
		return MultisigChainConfig{}, ErrNotMultisig
	}
	threshold, err := r.rules.policies.GetThreshold(ctx, policy, found.ID, account)
	if err != nil {
		return MultisigChainConfig{}, fmt.Errorf("%w: threshold: %v", ErrChainUnavailable, err)
	}

	owners := make([]MultisigOwner, len(found.Signers))
	for i, sg := range found.Signers {
		owners[i] = r.owner(sg)
		if i < len(found.SignerIDs) {
			id := found.SignerIDs[i]
			owners[i].SignerID = &id
		}
	}
	sort.Slice(owners, func(i, j int) bool { return owners[i].SignerKey < owners[j].SignerKey })
	return MultisigChainConfig{
		Address:         account,
		RuleID:          found.ID,
		Threshold:       threshold,
		ThresholdPolicy: policy,
		Owners:          owners,
		LatestLedger:    latest,
	}, nil
}

func (r *MultisigChainReader) owner(sg ContextRuleSigner) MultisigOwner {
	return ownerFromSigner(sg, r.webauthnVerifier, r.ed25519Verifier)
}

// ownerFromSigner gives an on-chain signer its spec signer key and kind.
func ownerFromSigner(sg ContextRuleSigner, webauthnVerifier, ed25519Verifier string) MultisigOwner {
	switch sg.Kind {
	case "Delegated":
		if strings.HasPrefix(sg.GAddress, "G") {
			return MultisigOwner{SignerKey: OwnerKindDelegated + ":" + sg.GAddress, Kind: OwnerKindDelegated, GAddress: sg.GAddress}
		}
	case "External":
		key := strings.ToLower(sg.KeyDataHex)
		raw, err := hex.DecodeString(key)
		if err != nil {
			break
		}
		isEd := sg.VerifierAddress == ed25519Verifier && ed25519Verifier != ""
		isWebauthn := sg.VerifierAddress == webauthnVerifier && webauthnVerifier != ""
		// Fall back to the key's shape when a verifier isn't configured.
		if !isEd && !isWebauthn {
			isEd = len(raw) == 32
			isWebauthn = len(raw) > 65 && raw[0] == 0x04
		}
		if isEd && len(raw) == 32 {
			return MultisigOwner{SignerKey: OwnerKindEd25519 + ":" + key, Kind: OwnerKindEd25519, VerifierAddress: sg.VerifierAddress, KeyDataHex: key, PublicKeyHex: key}
		}
		if isWebauthn && len(raw) > 65 {
			return MultisigOwner{
				SignerKey: OwnerKindWebauthn + ":" + key, Kind: OwnerKindWebauthn, VerifierAddress: sg.VerifierAddress,
				KeyDataHex: key, CredentialID: base64.RawURLEncoding.EncodeToString(raw[65:]),
			}
		}
	}
	// Shown as "Unsupported owner", never hidden (spec §5.1).
	ident := sg.GAddress
	if ident == "" {
		ident = sg.VerifierAddress + "/" + strings.ToLower(sg.KeyDataHex)
	}
	return MultisigOwner{SignerKey: OwnerKindUnsupported + ":" + ident, Kind: OwnerKindUnsupported, VerifierAddress: sg.VerifierAddress, KeyDataHex: sg.KeyDataHex, GAddress: sg.GAddress}
}

// sameOwnerKey reports whether an ed25519 key and a delegated G-address name
// the same public key, which counts as the same owner (spec §5.3).
func sameOwnerKey(a, b string) bool {
	pa, oka := ownerPublicKeyHex(a)
	pb, okb := ownerPublicKeyHex(b)
	return oka && okb && pa == pb
}

// ownerPublicKeyHex returns the raw ed25519 public key behind an ed25519 or
// delegated signer key.
func ownerPublicKeyHex(signerKey string) (string, bool) {
	switch {
	case strings.HasPrefix(signerKey, OwnerKindEd25519+":"):
		return strings.TrimPrefix(signerKey, OwnerKindEd25519+":"), true
	case strings.HasPrefix(signerKey, OwnerKindDelegated+":"):
		raw, err := strkey.Decode(strkey.VersionByteAccountID, strings.TrimPrefix(signerKey, OwnerKindDelegated+":"))
		if err != nil {
			return "", false
		}
		return hex.EncodeToString(raw), true
	}
	return "", false
}

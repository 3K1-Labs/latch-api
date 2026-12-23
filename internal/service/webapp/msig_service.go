package webapp

// The shared multisig service (00-MULTISIG_SPEC §13), served to the extension
// at /api/multisig/v2 and to mobile at /v1/multisig. A session only holds
// proved signer keys; every wallet action also checks, against the chain,
// that the key is a current owner. Nothing here trusts a user id.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	db "github.com/latch/backend/internal/db/generated"
	"github.com/stellar/go-stellar-sdk/strkey"
)

const (
	msigNonceTTL      = 5 * time.Minute
	msigProofTTL      = 30 * 24 * time.Hour
	msigChainCacheTTL = 10 * time.Second
	msigMaxOwners     = 10

	MsigSessionWebapp = "webapp"
	MsigSessionMobile = "mobile"

	msigDiscoverable = "webauthn:discoverable"
)

// MsigSession is the caller's session: a webapp sid or a mobile JWT subject.
type MsigSession struct {
	Kind string
	Ref  string
}

// MsigError carries the spec's HTTP status and error code (§13.4).
type MsigError struct {
	Status  int
	Code    string
	Message string
}

func (e *MsigError) Error() string { return e.Message }

func msigErr(status int, code, format string, args ...any) *MsigError {
	return &MsigError{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

func msigBadRequest(format string, args ...any) *MsigError {
	return msigErr(http.StatusBadRequest, "invalid_request", format, args...)
}

var (
	errMsigNotFound         = msigErr(http.StatusNotFound, "not_found", "not found")
	errMsigNotProved        = msigErr(http.StatusUnauthorized, "signer_not_proved", "prove an owner key first")
	errMsigNotOwner         = msigErr(http.StatusForbidden, "not_an_owner", "none of your proved keys is an owner of this wallet")
	errMsigChainUnavailable = msigErr(http.StatusServiceUnavailable, "chain_unavailable", "the chain could not be read; try again")
	errMsigInvalidProof     = msigErr(http.StatusBadRequest, "invalid_proof", "the key proof is not valid; get a new challenge")
	errMsigInvalidSignature = msigErr(http.StatusBadRequest, "invalid_signature", "the approval signature is not valid")
	errMsigInviteGone       = msigErr(http.StatusGone, "invite_unavailable", "this invite was used, revoked or has expired")
)

// ── signer refs and keys (spec §5.2, §13.2) ────────────────────────────────

// MsigSignerRef is the spec's SignerRef, or {kind: "webauthn-discoverable"}.
type MsigSignerRef struct {
	Kind         string `json:"kind"`
	KeyDataHex   string `json:"keyDataHex,omitempty"`
	PublicKeyHex string `json:"publicKeyHex,omitempty"`
	GAddress     string `json:"gAddress,omitempty"`
}

// signerKey validates the ref and returns its canonical signer key.
func (r MsigSignerRef) signerKey() (string, error) {
	switch r.Kind {
	case OwnerKindWebauthn:
		k := normalizeHex(r.KeyDataHex)
		if !isValidWebauthnKeyDataHex(k) {
			return "", msigBadRequest("keyDataHex is not a passkey key")
		}
		return OwnerKindWebauthn + ":" + k, nil
	case OwnerKindEd25519:
		k := normalizeHex(r.PublicKeyHex)
		if !isValidEd25519PublicKeyHex(k) {
			return "", msigBadRequest("publicKeyHex is not an ed25519 key")
		}
		return OwnerKindEd25519 + ":" + k, nil
	case OwnerKindDelegated:
		if !isValidGAddress(r.GAddress) {
			return "", msigBadRequest("gAddress is not an account address")
		}
		return OwnerKindDelegated + ":" + r.GAddress, nil
	case "webauthn-discoverable":
		return msigDiscoverable, nil
	}
	return "", msigBadRequest("unknown signer kind %q", r.Kind)
}

// signerRefFromKey parses a canonical signer key.
func signerRefFromKey(key string) (MsigSignerRef, error) {
	kind, rest, ok := strings.Cut(key, ":")
	if !ok {
		return MsigSignerRef{}, msigBadRequest("signerKey is not valid")
	}
	var r MsigSignerRef
	switch kind {
	case OwnerKindWebauthn:
		r = MsigSignerRef{Kind: kind, KeyDataHex: rest}
	case OwnerKindEd25519:
		r = MsigSignerRef{Kind: kind, PublicKeyHex: rest}
	case OwnerKindDelegated:
		r = MsigSignerRef{Kind: kind, GAddress: rest}
	default:
		return MsigSignerRef{}, msigBadRequest("signerKey is not valid")
	}
	canonical, err := r.signerKey()
	if err != nil || canonical != key {
		return MsigSignerRef{}, msigBadRequest("signerKey is not valid")
	}
	return r, nil
}

// webauthnCredentialID is the base64url credential id inside keyData.
func webauthnCredentialID(keyDataHex string) string {
	raw, err := hex.DecodeString(normalizeHex(keyDataHex))
	if err != nil || len(raw) <= 65 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw[65:])
}

// sameOwner reports whether two signer keys are one owner, counting an
// ed25519 key and the delegated form of the same public key as one (§5.3).
func sameOwner(a, b string) bool {
	return a == b || sameOwnerKey(a, b)
}

// ── service ────────────────────────────────────────────────────────────────

type msigChainEntry struct {
	cfg MultisigChainConfig
	at  time.Time
}

// MsigService is the shared multisig service.
type MsigService struct {
	sqlDB      *sql.DB
	q          *db.Queries
	chain      *MultisigChainReader
	proposals  *MultisigProposalService // builders, simulation, delegated templates
	factory    smartAccountFactory
	txSvc      transactionSubmitter
	indexer    accountIndexer
	network    string // "mainnet" | "testnet"
	passphrase string
	ed25519Ver string
	rpIDs      []string
	now        func() time.Time

	mu    sync.Mutex
	cache map[string]msigChainEntry
}

// MsigConfig is MsigService's wiring.
type MsigConfig struct {
	Network                string
	NetworkPassphrase      string
	Ed25519VerifierAddress string
	WebAuthnRPIDs          []string // allowed passkey RP ids; empty skips the check
}

func NewMsigService(sqlDB *sql.DB, q *db.Queries, chain *MultisigChainReader, proposals *MultisigProposalService, factory smartAccountFactory, txSvc transactionSubmitter, indexer accountIndexer, cfg MsigConfig) *MsigService {
	return &MsigService{
		sqlDB: sqlDB, q: q, chain: chain, proposals: proposals, factory: factory, txSvc: txSvc, indexer: indexer,
		network: cfg.Network, passphrase: cfg.NetworkPassphrase, ed25519Ver: cfg.Ed25519VerifierAddress,
		rpIDs: cfg.WebAuthnRPIDs, now: time.Now, cache: map[string]msigChainEntry{},
	}
}

func (s *MsigService) nowMs() int64 { return s.now().UnixMilli() }

// readChain reads a wallet's owners and threshold, from a short cache unless
// fresh is set. A failed read is ErrChainUnavailable, never "not an owner".
func (s *MsigService) readChain(ctx context.Context, address string, fresh bool) (MultisigChainConfig, error) {
	if !fresh {
		s.mu.Lock()
		e, ok := s.cache[address]
		s.mu.Unlock()
		if ok && s.now().Sub(e.at) < msigChainCacheTTL {
			return e.cfg, nil
		}
	}
	cfg, err := s.chain.Read(ctx, address)
	if err != nil {
		if errors.Is(err, ErrNotMultisig) {
			return MultisigChainConfig{}, errMsigNotFound
		}
		slog.Warn("multisig chain read failed", "smartAccountAddress", address, "err", err)
		return MultisigChainConfig{}, errMsigChainUnavailable
	}
	s.mu.Lock()
	s.cache[address] = msigChainEntry{cfg: cfg, at: s.now()}
	s.mu.Unlock()
	return cfg, nil
}

func (s *MsigService) forgetChain(address string) {
	s.mu.Lock()
	delete(s.cache, address)
	s.mu.Unlock()
}

// provedKeys returns the session's unexpired proved keys.
func (s *MsigService) provedKeys(ctx context.Context, sess MsigSession) ([]string, error) {
	rows, err := s.q.MsigListProvedSigners(ctx, db.MsigListProvedSignersParams{SessionKind: sess.Kind, SessionRef: sess.Ref, ExpiresAt: s.nowMs()})
	if err != nil {
		return nil, fmt.Errorf("list proved signers: %w", err)
	}
	keys := make([]string, len(rows))
	for i, r := range rows {
		keys[i] = r.SignerKey
	}
	return keys, nil
}

// ownerKeysIn returns the chain owners' signer keys that any of keys names.
func ownerKeysIn(cfg MultisigChainConfig, keys []string) []string {
	var out []string
	for _, k := range keys {
		if o, ok := cfg.Owner(k); ok && !containsStr(out, o.SignerKey) {
			out = append(out, o.SignerKey)
		}
	}
	sort.Strings(out)
	return out
}

func containsStr(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// requireOwner is the one access check (backend guide B2): the session must
// hold an unexpired proved key that is a current on-chain owner. It returns
// the chain config and the caller's owner keys, in their on-chain form.
func (s *MsigService) requireOwner(ctx context.Context, sess MsigSession, address string) (MultisigChainConfig, []string, error) {
	proved, err := s.provedKeys(ctx, sess)
	if err != nil {
		return MultisigChainConfig{}, nil, err
	}
	if len(proved) == 0 {
		return MultisigChainConfig{}, nil, errMsigNotProved
	}
	cfg, err := s.readChain(ctx, address, false)
	if err != nil {
		return MultisigChainConfig{}, nil, err
	}
	mine := ownerKeysIn(cfg, proved)
	if len(mine) == 0 {
		// The index or cache may be behind a just-added owner: read again.
		if cfg, err = s.readChain(ctx, address, true); err != nil {
			return MultisigChainConfig{}, nil, err
		}
		if mine = ownerKeysIn(cfg, proved); len(mine) == 0 {
			return MultisigChainConfig{}, nil, errMsigNotOwner
		}
	}
	return cfg, mine, nil
}

// requireProvedKey checks that the session has proved key (any form of it).
func (s *MsigService) requireProvedKey(ctx context.Context, sess MsigSession, key string) error {
	proved, err := s.provedKeys(ctx, sess)
	if err != nil {
		return err
	}
	for _, k := range proved {
		if sameOwner(k, key) {
			return nil
		}
	}
	return errMsigNotProved
}

// ── key proofs (spec §6) ───────────────────────────────────────────────────

// MsigProof is the spec's Proof. Assertion fields are base64url.
type MsigProof struct {
	NonceHex     string              `json:"nonceHex"`
	SignatureHex string              `json:"signatureHex,omitempty"`
	Assertion    *MsigProofAssertion `json:"assertion,omitempty"`
}

type MsigProofAssertion struct {
	CredentialID      string `json:"credentialId"`
	AuthenticatorData string `json:"authenticatorData"`
	ClientDataJSON    string `json:"clientDataJSON"`
	Signature         string `json:"signature"`
}

func proofMessage(network, signer, purpose, contextID, nonceHex string) []byte {
	return []byte("latch-signer-proof:v1\n" + network + "\n" + signer + "\n" + purpose + "\n" + contextID + "\n" + nonceHex)
}

func proofDigest(network, signer, purpose, contextID, nonceHex string) []byte {
	d := sha256.Sum256(proofMessage(network, signer, purpose, contextID, nonceHex))
	return d[:]
}

// proofSignedText is what ed25519 and delegated keys sign (spec §6).
func proofSignedText(digest []byte) []byte {
	return []byte("Latch Signer Proof:\n" + hex.EncodeToString(digest))
}

// sep53Hash is SEP-53's message hash for a G… key's message signature.
func sep53Hash(message []byte) []byte {
	h := sha256.Sum256(append([]byte("Stellar Signed Message:\n"), message...))
	return h[:]
}

// Challenge issues a nonce for a key proof.
func (s *MsigService) Challenge(ctx context.Context, sess MsigSession, signer MsigSignerRef, purpose, contextID string) (nonceHex string, expiresAt int64, err error) {
	key, err := signer.signerKey()
	if err != nil {
		return "", 0, err
	}
	switch purpose {
	case "session":
		if contextID != "" {
			return "", 0, msigBadRequest("a session proof has no contextId")
		}
	case "join", "deploy":
		if contextID == "" {
			return "", 0, msigBadRequest("contextId is required for a %s proof", purpose)
		}
		if key == msigDiscoverable {
			return "", 0, msigBadRequest("a discoverable passkey can only make a session proof")
		}
	default:
		return "", 0, msigBadRequest("purpose must be session, join or deploy")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", 0, fmt.Errorf("generate nonce: %w", err)
	}
	nonceHex = hex.EncodeToString(raw)
	now := s.now()
	expiresAt = now.Add(msigNonceTTL).UnixMilli()
	if err := s.q.MsigInsertNonce(ctx, db.MsigInsertNonceParams{
		NonceHex: nonceHex, SessionKind: sess.Kind, SessionRef: sess.Ref, Signer: key,
		Network: s.network, Purpose: purpose, ContextID: contextID, ExpiresAt: expiresAt,
	}); err != nil {
		return "", 0, fmt.Errorf("store nonce: %w", err)
	}
	// Opportunistic cleanup; nonces are worthless after expiry.
	_ = s.q.MsigDeleteOldNonces(ctx, now.Add(-time.Hour).UnixMilli())
	return nonceHex, expiresAt, nil
}

// checkProof consumes the nonce, then verifies the proof for signer and
// purpose. It returns the proved signer key (resolved, for a discoverable
// passkey).
func (s *MsigService) checkProof(ctx context.Context, sess MsigSession, signer MsigSignerRef, proof MsigProof, purpose, contextID string) (string, MsigSignerRef, error) {
	key, err := signer.signerKey()
	if err != nil {
		return "", MsigSignerRef{}, err
	}
	// Consume first: a nonce never gets a second try, valid or not.
	n, err := s.q.MsigConsumeNonce(ctx, db.MsigConsumeNonceParams{NonceHex: strings.ToLower(proof.NonceHex), Now: s.nowMs()})
	if errors.Is(err, sql.ErrNoRows) {
		return "", MsigSignerRef{}, errMsigInvalidProof
	}
	if err != nil {
		return "", MsigSignerRef{}, fmt.Errorf("consume nonce: %w", err)
	}
	if n.SessionKind != sess.Kind || n.SessionRef != sess.Ref || n.Signer != key || n.Network != s.network ||
		n.Purpose != purpose || n.ContextID != contextID {
		return "", MsigSignerRef{}, errMsigInvalidProof
	}
	digest := proofDigest(n.Network, n.Signer, n.Purpose, n.ContextID, n.NonceHex)

	switch signer.Kind {
	case OwnerKindEd25519, OwnerKindDelegated:
		sig, err := hex.DecodeString(normalizeHex(proof.SignatureHex))
		if err != nil || len(sig) != ed25519.SignatureSize {
			return "", MsigSignerRef{}, errMsigInvalidProof
		}
		var pub []byte
		msg := proofSignedText(digest)
		if signer.Kind == OwnerKindEd25519 {
			pub, _ = hex.DecodeString(normalizeHex(signer.PublicKeyHex))
		} else {
			pub, _ = strkey.Decode(strkey.VersionByteAccountID, signer.GAddress)
			msg = sep53Hash(msg)
		}
		if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, msg, sig) {
			return "", MsigSignerRef{}, errMsigInvalidProof
		}
		return key, signer, nil

	case OwnerKindWebauthn, "webauthn-discoverable":
		a := proof.Assertion
		if a == nil {
			return "", MsigSignerRef{}, errMsigInvalidProof
		}
		var candidates []string
		credID := normalizeCredentialID(a.CredentialID)
		if signer.Kind == OwnerKindWebauthn {
			candidates = []string{normalizeHex(signer.KeyDataHex)}
			if credID != "" && credID != webauthnCredentialID(signer.KeyDataHex) {
				return "", MsigSignerRef{}, errMsigInvalidProof
			}
		} else {
			if credID == "" {
				return "", MsigSignerRef{}, errMsigInvalidProof
			}
			if candidates, err = s.q.MsigPasskeyKeysByCredential(ctx, credID); err != nil {
				return "", MsigSignerRef{}, fmt.Errorf("look up passkey: %w", err)
			}
		}
		// Several stored keys could claim one credential id: accept only the
		// one the assertion actually verifies against.
		for _, kd := range candidates {
			kd = normalizeHex(kd)
			if webauthnCredentialID(kd) != credID && signer.Kind != OwnerKindWebauthn {
				continue
			}
			if verifyPasskeyAssertion(kd, *a, digest, s.rpIDs) == nil {
				ref := MsigSignerRef{Kind: OwnerKindWebauthn, KeyDataHex: kd}
				// Remember it, so a passkey with no personal wallet can sign
				// in on a new device (spec §6.1, §7.2).
				_ = s.q.MsigUpsertPasskey(ctx, db.MsigUpsertPasskeyParams{CredentialID: webauthnCredentialID(kd), KeyDataHex: kd, CreatedAt: s.nowMs()})
				return OwnerKindWebauthn + ":" + kd, ref, nil
			}
		}
		return "", MsigSignerRef{}, errMsigInvalidProof
	}
	return "", MsigSignerRef{}, errMsigInvalidProof
}

// Verify checks a session proof and records the key as proved.
func (s *MsigService) Verify(ctx context.Context, sess MsigSession, signer MsigSignerRef, proof MsigProof) (string, MsigSignerRef, int64, error) {
	key, ref, err := s.checkProof(ctx, sess, signer, proof, "session", "")
	if err != nil {
		return "", MsigSignerRef{}, 0, err
	}
	until, err := s.recordProved(ctx, sess, key)
	return key, ref, until, err
}

func (s *MsigService) recordProved(ctx context.Context, sess MsigSession, key string) (int64, error) {
	now := s.now()
	until := now.Add(msigProofTTL).UnixMilli()
	if err := s.q.MsigUpsertProvedSigner(ctx, db.MsigUpsertProvedSignerParams{
		SessionKind: sess.Kind, SessionRef: sess.Ref, SignerKey: key, ProvedAt: now.UnixMilli(), ExpiresAt: until,
	}); err != nil {
		return 0, fmt.Errorf("record proved signer: %w", err)
	}
	return until, nil
}

// ProvedSigners lists the session's proved keys.
func (s *MsigService) ProvedSigners(ctx context.Context, sess MsigSession) ([]string, error) {
	return s.provedKeys(ctx, sess)
}

// ForgetSigners clears the session's proved keys.
func (s *MsigService) ForgetSigners(ctx context.Context, sess MsigSession) error {
	return s.q.MsigDeleteProvedSigners(ctx, db.MsigDeleteProvedSignersParams{SessionKind: sess.Kind, SessionRef: sess.Ref})
}

// ── passkey signatures ─────────────────────────────────────────────────────

type ecdsaSig struct{ R, S *big.Int }

// rawLowS returns a passkey signature as 64-byte r||s with low S. It accepts
// the DER a browser or phone returns, or raw r||s.
func rawLowS(sig []byte) ([]byte, *big.Int, *big.Int, error) {
	var r, s *big.Int
	if len(sig) == 64 {
		r, s = new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	} else {
		var parsed ecdsaSig
		rest, err := asn1.Unmarshal(sig, &parsed)
		if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
			return nil, nil, nil, errors.New("signature is not DER or r||s")
		}
		r, s = parsed.R, parsed.S
	}
	n := elliptic.P256().Params().N
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return nil, nil, nil, errors.New("signature out of range")
	}
	if s.Cmp(p256HalfOrder) > 0 {
		s = new(big.Int).Sub(n, s)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, r, s, nil
}

func decodeB64URL(v string) ([]byte, error) {
	v = strings.TrimRight(strings.ReplaceAll(strings.ReplaceAll(v, "+", "-"), "/", "_"), "=")
	return base64.RawURLEncoding.DecodeString(v)
}

// verifyPasskeyAssertion checks a key-proof assertion: flags, RP id,
// client data and the P-256 signature over challenge.
func verifyPasskeyAssertion(keyDataHex string, a MsigProofAssertion, challenge []byte, rpIDs []string) error {
	authData, err1 := decodeB64URL(a.AuthenticatorData)
	clientData, err2 := decodeB64URL(a.ClientDataJSON)
	sigBytes, err3 := decodeB64URL(a.Signature)
	if err1 != nil || err2 != nil || err3 != nil || len(authData) < 37 {
		return errMsigInvalidProof
	}
	if flags := authData[32]; flags&authDataFlagUP == 0 || flags&authDataFlagUV == 0 {
		return errMsigInvalidProof
	}
	if len(rpIDs) > 0 {
		ok := false
		for _, id := range rpIDs {
			h := sha256.Sum256([]byte(id))
			if subtle.ConstantTimeCompare(h[:], authData[:32]) == 1 {
				ok = true
			}
		}
		if !ok {
			return errMsigInvalidProof
		}
	}
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
	}
	if json.Unmarshal(clientData, &cd) != nil || cd.Type != "webauthn.get" ||
		subtle.ConstantTimeCompare([]byte(strings.TrimRight(cd.Challenge, "=")), []byte(base64.RawURLEncoding.EncodeToString(challenge))) != 1 {
		return errMsigInvalidProof
	}
	keyData, err := hex.DecodeString(normalizeHex(keyDataHex))
	if err != nil || len(keyData) < 65 || keyData[0] != 0x04 {
		return errMsigInvalidProof
	}
	x, y := new(big.Int).SetBytes(keyData[1:33]), new(big.Int).SetBytes(keyData[33:65])
	if !elliptic.P256().IsOnCurve(x, y) {
		return errMsigInvalidProof
	}
	_, r, sv, err := rawLowS(sigBytes)
	if err != nil {
		return errMsigInvalidProof
	}
	cdHash := sha256.Sum256(clientData)
	signed := sha256.Sum256(append(append([]byte{}, authData...), cdHash[:]...))
	// ECDSA accepts (r, s) and (r, n−s) alike, so the low-S form verifies.
	if !ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, signed[:], r, sv) {
		return errMsigInvalidProof
	}
	return nil
}

// webauthnSigDataXdrHexFromAssertion turns an approval assertion into the
// WebAuthnSigData XDR the on-chain verifier reads.
func webauthnSigDataXdrHexFromAssertion(authenticatorData, clientDataJSON, signature string) (string, error) {
	authData, err1 := decodeB64URL(authenticatorData)
	clientData, err2 := decodeB64URL(clientDataJSON)
	sigBytes, err3 := decodeB64URL(signature)
	if err1 != nil || err2 != nil || err3 != nil {
		return "", errMsigInvalidSignature
	}
	raw, _, _, err := rawLowS(sigBytes)
	if err != nil {
		return "", errMsigInvalidSignature
	}
	val := scMap(
		scMapEntry("authenticator_data", scBytes(authData)),
		scMapEntry("client_data", scBytes(clientData)),
		scMapEntry("signature", scBytes(raw)),
	)
	bin, err := val.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("encode sig data: %w", err)
	}
	return hex.EncodeToString(bin), nil
}

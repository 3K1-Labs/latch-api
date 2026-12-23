package webapp

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// ErrMultisigApprovalSignatureInvalid is returned when an approval's
// signature would not pass the on-chain verifier. Approvals are checked on
// arrival so a bad one never counts towards the threshold (backend guide F2).
var ErrMultisigApprovalSignatureInvalid = errors.New("the approval signature is not valid for this proposal")

// WebAuthn authenticator-data flag bits, as checked by the deployed
// stellar-accounts webauthn verifier.
const (
	authDataFlagUP = 0x01 // user present
	authDataFlagUV = 0x04 // user verified
	authDataFlagBE = 0x08 // backup eligible
	authDataFlagBS = 0x10 // backup state
)

// p256HalfOrder is n/2 for P-256. Soroban's secp256r1 check only accepts
// low-S signatures.
var p256HalfOrder = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

// webauthnSigData is the decoded WebAuthnSigData struct the verifier reads.
type webauthnSigData struct {
	AuthenticatorData []byte
	ClientData        []byte
	Signature         []byte
}

func decodeWebauthnSigData(sigDataXdrHex string) (webauthnSigData, error) {
	raw, err := hex.DecodeString(normalizeHex(sigDataXdrHex))
	if err != nil {
		return webauthnSigData{}, fmt.Errorf("%w: sig data is not hex", ErrMultisigApprovalSignatureInvalid)
	}
	var val xdr.ScVal
	if err := val.UnmarshalBinary(raw); err != nil {
		return webauthnSigData{}, fmt.Errorf("%w: sig data is not XDR", ErrMultisigApprovalSignatureInvalid)
	}
	m, ok := val.GetMap()
	if !ok || m == nil {
		return webauthnSigData{}, fmt.Errorf("%w: sig data is not a map", ErrMultisigApprovalSignatureInvalid)
	}
	var out webauthnSigData
	for _, entry := range *m {
		sym, ok := entry.Key.GetSym()
		if !ok {
			continue
		}
		b, ok := entry.Val.GetBytes()
		if !ok {
			return webauthnSigData{}, fmt.Errorf("%w: sig data field %s is not bytes", ErrMultisigApprovalSignatureInvalid, sym)
		}
		switch string(sym) {
		case "authenticator_data":
			out.AuthenticatorData = b
		case "client_data":
			out.ClientData = b
		case "signature":
			out.Signature = b
		}
	}
	return out, nil
}

// verifyWebauthnApproval checks a passkey approval the way the on-chain
// verifier will: flags, clientData type and challenge, and the P-256
// signature against the owner's key.
func verifyWebauthnApproval(sigDataXdrHex, keyDataHex string, digest []byte) error {
	sig, err := decodeWebauthnSigData(sigDataXdrHex)
	if err != nil {
		return err
	}
	if len(sig.AuthenticatorData) < 37 {
		return fmt.Errorf("%w: authenticator data too short", ErrMultisigApprovalSignatureInvalid)
	}
	flags := sig.AuthenticatorData[32]
	if flags&authDataFlagUP == 0 || flags&authDataFlagUV == 0 {
		return fmt.Errorf("%w: user presence and verification are required", ErrMultisigApprovalSignatureInvalid)
	}
	if flags&authDataFlagBS != 0 && flags&authDataFlagBE == 0 {
		return fmt.Errorf("%w: invalid backup state", ErrMultisigApprovalSignatureInvalid)
	}

	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(sig.ClientData, &cd); err != nil {
		return fmt.Errorf("%w: client data is not JSON", ErrMultisigApprovalSignatureInvalid)
	}
	if cd.Type != "webauthn.get" {
		return fmt.Errorf("%w: client data type is not webauthn.get", ErrMultisigApprovalSignatureInvalid)
	}
	want := base64.RawURLEncoding.EncodeToString(digest)
	if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(want)) != 1 {
		return fmt.Errorf("%w: challenge is not this proposal's digest", ErrMultisigApprovalSignatureInvalid)
	}

	if len(sig.Signature) != 64 {
		return fmt.Errorf("%w: signature must be 64 bytes", ErrMultisigApprovalSignatureInvalid)
	}
	keyData, err := hex.DecodeString(normalizeHex(keyDataHex))
	if err != nil || len(keyData) < 65 || keyData[0] != 0x04 {
		return fmt.Errorf("%w: owner key is not a P-256 key", ErrMultisigApprovalSignatureInvalid)
	}
	x, y := new(big.Int).SetBytes(keyData[1:33]), new(big.Int).SetBytes(keyData[33:65])
	if !elliptic.P256().IsOnCurve(x, y) {
		return fmt.Errorf("%w: owner key is not on the curve", ErrMultisigApprovalSignatureInvalid)
	}
	r, s := new(big.Int).SetBytes(sig.Signature[:32]), new(big.Int).SetBytes(sig.Signature[32:])
	if s.Cmp(p256HalfOrder) > 0 {
		return fmt.Errorf("%w: signature is not low-S", ErrMultisigApprovalSignatureInvalid)
	}

	cdHash := sha256.Sum256(sig.ClientData)
	signed := sha256.Sum256(append(append([]byte{}, sig.AuthenticatorData...), cdHash[:]...))
	if !ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, signed[:], r, s) {
		return fmt.Errorf("%w: signature does not verify", ErrMultisigApprovalSignatureInvalid)
	}
	return nil
}

// ed25519ApprovalMessage is what an ed25519 owner signs: the fixed prefix and
// the auth digest in lowercase hex (spec §5.1).
func ed25519ApprovalMessage(digest []byte) []byte {
	return []byte("Stellar Smart Account Auth:\n" + hex.EncodeToString(digest))
}

// verifyEd25519Approval checks an ed25519 owner's approval signature.
func verifyEd25519Approval(publicKeyHex, signatureHex string, digest []byte) error {
	pub, err := hex.DecodeString(normalizeHex(publicKeyHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: owner key is not an ed25519 key", ErrMultisigApprovalSignatureInvalid)
	}
	sig, err := hex.DecodeString(normalizeHex(signatureHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: signature must be 64 bytes", ErrMultisigApprovalSignatureInvalid)
	}
	if !ed25519.Verify(pub, ed25519ApprovalMessage(digest), sig) {
		return fmt.Errorf("%w: signature does not verify", ErrMultisigApprovalSignatureInvalid)
	}
	return nil
}

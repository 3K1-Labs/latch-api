package webapp

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigHash_IgnoresOwnerOrder(t *testing.T) {
	a := configHash("testnet", 2, "ab", []string{"webauthn:02", "ed25519:01"})
	b := configHash("testnet", 2, "ab", []string{"ed25519:01", "webauthn:02"})
	assert.Equal(t, a, b)

	want := sha256.Sum256([]byte("latch-multisig-config:v1\ntestnet\n2\nab\ned25519:01,webauthn:02"))
	assert.Equal(t, hex.EncodeToString(want[:]), a)

	assert.NotEqual(t, a, configHash("testnet", 1, "ab", []string{"ed25519:01", "webauthn:02"}))
	assert.NotEqual(t, a, configHash("mainnet", 2, "ab", []string{"ed25519:01", "webauthn:02"}))
}

func TestHasDuplicateOwner_Ed25519AndDelegatedAreOneOwner(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	g, err := strkey.Encode(strkey.VersionByteAccountID, pub)
	require.NoError(t, err)

	edKey := "ed25519:" + hex.EncodeToString(pub)
	assert.True(t, sameOwner(edKey, "delegated:"+g))
	assert.True(t, hasDuplicateOwner([]string{"webauthn:aa", edKey, "delegated:" + g}))
	assert.False(t, hasDuplicateOwner([]string{"webauthn:aa", edKey}))
}

func TestProofMessage_Format(t *testing.T) {
	msg := proofMessage("testnet", "ed25519:01", "join", "inv-1", "ff")
	assert.Equal(t, "latch-signer-proof:v1\ntestnet\ned25519:01\njoin\ninv-1\nff", string(msg))

	digest := proofDigest("testnet", "ed25519:01", "join", "inv-1", "ff")
	want := sha256.Sum256(msg)
	assert.Equal(t, want[:], digest)
	assert.Equal(t, "Latch Signer Proof:\n"+hex.EncodeToString(digest), string(proofSignedText(digest)))
}

type msigTestPasskey struct {
	priv       *ecdsa.PrivateKey
	keyDataHex string
}

func newMsigTestPasskey(t *testing.T) msigTestPasskey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub := make([]byte, 65)
	pub[0] = 0x04
	priv.X.FillBytes(pub[1:33])
	priv.Y.FillBytes(pub[33:65])
	credID := []byte("credential-id-1")
	return msigTestPasskey{priv: priv, keyDataHex: hex.EncodeToString(append(pub, credID...))}
}

// assert builds a WebAuthn assertion over challenge.
func (p msigTestPasskey) assert(t *testing.T, rpID string, flags byte, typ string, challenge []byte) MsigProofAssertion {
	t.Helper()
	rp := sha256.Sum256([]byte(rpID))
	authData := append(append([]byte{}, rp[:]...), flags, 0, 0, 0, 1)
	cd, err := json.Marshal(map[string]string{
		"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": "https://" + rpID,
	})
	require.NoError(t, err)
	cdHash := sha256.Sum256(cd)
	signed := sha256.Sum256(append(append([]byte{}, authData...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.priv, signed[:])
	require.NoError(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	return MsigProofAssertion{
		CredentialID:      enc([]byte("credential-id-1")),
		AuthenticatorData: enc(authData),
		ClientDataJSON:    enc(cd),
		Signature:         enc(sig),
	}
}

func TestVerifyPasskeyAssertion(t *testing.T) {
	pk := newMsigTestPasskey(t)
	challenge := proofDigest("testnet", msigDiscoverable, "session", "", "ab")
	rpIDs := []string{"uselatch.app"}
	const upUV = authDataFlagUP | authDataFlagUV

	assert.NoError(t, verifyPasskeyAssertion(pk.keyDataHex, pk.assert(t, "uselatch.app", upUV, "webauthn.get", challenge), challenge, rpIDs))
	assert.Equal(t, "Y3JlZGVudGlhbC1pZC0x", webauthnCredentialID(pk.keyDataHex))

	cases := map[string]MsigProofAssertion{
		"other rp":        pk.assert(t, "evil.example", upUV, "webauthn.get", challenge),
		"no user verify":  pk.assert(t, "uselatch.app", authDataFlagUP, "webauthn.get", challenge),
		"create, not get": pk.assert(t, "uselatch.app", upUV, "webauthn.create", challenge),
		"other challenge": pk.assert(t, "uselatch.app", upUV, "webauthn.get", []byte(strings.Repeat("x", 32))),
	}
	for name, a := range cases {
		assert.Error(t, verifyPasskeyAssertion(pk.keyDataHex, a, challenge, rpIDs), name)
	}

	other := newMsigTestPasskey(t)
	assert.Error(t, verifyPasskeyAssertion(other.keyDataHex, pk.assert(t, "uselatch.app", upUV, "webauthn.get", challenge), challenge, rpIDs))
}

// An approval assertion becomes sig data the on-chain verifier rules accept.
func TestWebauthnSigDataFromAssertion_PassesApprovalCheck(t *testing.T) {
	pk := newMsigTestPasskey(t)
	digest := sha256.Sum256([]byte("auth digest"))
	a := pk.assert(t, "uselatch.app", authDataFlagUP|authDataFlagUV, "webauthn.get", digest[:])

	sigHex, err := webauthnSigDataXdrHexFromAssertion(a.AuthenticatorData, a.ClientDataJSON, a.Signature)
	require.NoError(t, err)
	assert.NoError(t, verifyWebauthnApproval(sigHex, pk.keyDataHex, digest[:]))

	wrong := sha256.Sum256([]byte("another digest"))
	assert.Error(t, verifyWebauthnApproval(sigHex, pk.keyDataHex, wrong[:]))
}

func TestSignerRefRoundTrip(t *testing.T) {
	pk := newMsigTestPasskey(t)
	for _, key := range []string{"webauthn:" + pk.keyDataHex, "ed25519:" + strings.Repeat("ab", 32)} {
		ref, err := signerRefFromKey(key)
		require.NoError(t, err, key)
		got, err := ref.signerKey()
		require.NoError(t, err)
		assert.Equal(t, key, got)
	}
	_, err := signerRefFromKey("rsa:01")
	assert.Error(t, err)
}

func TestFactorySigners_SortedBySignerKey(t *testing.T) {
	pk := newMsigTestPasskey(t)
	ed := "ed25519:" + strings.Repeat("cd", 32)
	got, err := factorySigners([]string{"webauthn:" + pk.keyDataHex, ed})
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "ed25519", got[0].Type)
	assert.Equal(t, "webauthn", got[1].Type)
}

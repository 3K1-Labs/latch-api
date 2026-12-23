package webapp

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testPasskey is a P-256 key standing in for a passkey.
type testPasskey struct {
	priv       *ecdsa.PrivateKey
	keyDataHex string // 65-byte public key + a 16-byte credential id
}

func newTestPasskey(t *testing.T) testPasskey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub := make([]byte, 65)
	pub[0] = 0x04
	priv.X.FillBytes(pub[1:33])
	priv.Y.FillBytes(pub[33:65])
	cred := make([]byte, 16)
	_, _ = rand.Read(cred)
	return testPasskey{priv: priv, keyDataHex: hex.EncodeToString(append(pub, cred...))}
}

type sigDataOpts struct {
	flags      byte
	clientType string
	challenge  []byte // defaults to the digest
	highS      bool
}

// sign builds the hex WebAuthnSigData XDR a passkey would produce for digest.
func (p testPasskey) sign(t *testing.T, digest []byte, o sigDataOpts) string {
	t.Helper()
	if o.flags == 0 {
		o.flags = authDataFlagUP | authDataFlagUV | authDataFlagBE | authDataFlagBS
	}
	if o.clientType == "" {
		o.clientType = "webauthn.get"
	}
	if o.challenge == nil {
		o.challenge = digest
	}
	authData := make([]byte, 37)
	authData[32] = o.flags
	clientData := []byte(`{"type":"` + o.clientType + `","challenge":"` + base64.RawURLEncoding.EncodeToString(o.challenge) + `","origin":"https://uselatch.app"}`)
	cdHash := sha256.Sum256(clientData)
	signed := sha256.Sum256(append(append([]byte{}, authData...), cdHash[:]...))
	r, s, err := ecdsa.Sign(rand.Reader, p.priv, signed[:])
	require.NoError(t, err)
	n := elliptic.P256().Params().N
	if (s.Cmp(p256HalfOrder) > 0) != o.highS {
		s = new(big.Int).Sub(n, s)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	entries := xdr.ScMap{
		{Key: scSymbol("authenticator_data"), Val: scBytes(authData)},
		{Key: scSymbol("client_data"), Val: scBytes(clientData)},
		{Key: scSymbol("signature"), Val: scBytes(sig)},
	}
	m := &entries
	raw, err := xdr.ScVal{Type: xdr.ScValTypeScvMap, Map: &m}.MarshalBinary()
	require.NoError(t, err)
	return hex.EncodeToString(raw)
}

func TestVerifyWebauthnApproval(t *testing.T) {
	pk := newTestPasskey(t)
	other := newTestPasskey(t)
	digest := sha256.Sum256([]byte("proposal"))
	otherDigest := sha256.Sum256([]byte("another proposal"))

	t.Run("a valid approval passes", func(t *testing.T) {
		require.NoError(t, verifyWebauthnApproval(pk.sign(t, digest[:], sigDataOpts{}), pk.keyDataHex, digest[:]))
	})

	cases := []struct {
		name   string
		sig    string
		keyHex string
	}{
		{"signed by a different passkey", other.sign(t, digest[:], sigDataOpts{}), pk.keyDataHex},
		{"signed for a different proposal", pk.sign(t, digest[:], sigDataOpts{challenge: otherDigest[:]}), pk.keyDataHex},
		{"user not verified", pk.sign(t, digest[:], sigDataOpts{flags: authDataFlagUP}), pk.keyDataHex},
		{"user not present", pk.sign(t, digest[:], sigDataOpts{flags: authDataFlagUV}), pk.keyDataHex},
		{"backup state without eligibility", pk.sign(t, digest[:], sigDataOpts{flags: authDataFlagUP | authDataFlagUV | authDataFlagBS}), pk.keyDataHex},
		{"a registration, not an assertion", pk.sign(t, digest[:], sigDataOpts{clientType: "webauthn.create"}), pk.keyDataHex},
		{"high-S signature", pk.sign(t, digest[:], sigDataOpts{highS: true}), pk.keyDataHex},
		{"not XDR", "deadbeef", pk.keyDataHex},
		{"empty", "", pk.keyDataHex},
	}
	for _, tc := range cases {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			require.ErrorIs(t, verifyWebauthnApproval(tc.sig, tc.keyHex, digest[:]), ErrMultisigApprovalSignatureInvalid)
		})
	}
}

func TestVerifyEd25519Approval(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("proposal"))
	sig := ed25519.Sign(priv, ed25519ApprovalMessage(digest[:]))

	require.NoError(t, verifyEd25519Approval(hex.EncodeToString(pub), hex.EncodeToString(sig), digest[:]))

	// The message is the prefix plus the lowercase hex digest, not the raw digest.
	rawSig := ed25519.Sign(priv, digest[:])
	assert.ErrorIs(t, verifyEd25519Approval(hex.EncodeToString(pub), hex.EncodeToString(rawSig), digest[:]), ErrMultisigApprovalSignatureInvalid)

	other := sha256.Sum256([]byte("another"))
	assert.ErrorIs(t, verifyEd25519Approval(hex.EncodeToString(pub), hex.EncodeToString(sig), other[:]), ErrMultisigApprovalSignatureInvalid)
	assert.ErrorIs(t, verifyEd25519Approval("zz", hex.EncodeToString(sig), digest[:]), ErrMultisigApprovalSignatureInvalid)
}

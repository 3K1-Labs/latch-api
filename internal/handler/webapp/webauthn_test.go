package webapp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/latch/backend/internal/config"
	"github.com/latch/backend/internal/middleware"
	"github.com/latch/backend/internal/service/webapp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func init() {
	gin.SetMode(gin.TestMode)
}

func withSessionUserID(req *http.Request, id string) *http.Request {
	ctx := context.WithValue(req.Context(), middleware.SessionUserIDKey, id)
	return req.WithContext(ctx)
}

func testCfg() *config.Config {
	return &config.Config{
		WebAppWebAuthnRPID:   "latch.finance",
		WebAppWebAuthnOrigin: "https://latch.finance",
		AppEnv:               "development",
	}
}

func postJSONBody(v any) *bytes.Reader {
	b, _ := json.Marshal(v)
	return bytes.NewReader(b)
}

// ── RegistrationBegin ────────────────────────────────────────────────────────

func TestRegistrationBegin_Success(t *testing.T) {
	stub := &stubWebauthn{beginRegOpts: webapp.RegistrationOptions{Challenge: "chal", RPID: "latch.finance", UserID: "uid-b64", Timeout: 60000}}
	h := NewWebAuthnHandler(stub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)

	r := gin.New()
	r.POST("/begin", h.RegistrationBegin)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/begin", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"challenge":"chal"`)
	assert.Contains(t, w.Body.String(), `"attestation":"none"`)
}

func TestRegistrationBegin_HonorsDisplayName(t *testing.T) {
	stub := &stubWebauthn{beginRegOpts: webapp.RegistrationOptions{Challenge: "chal", RPID: "latch.finance", UserID: "uid-b64", Timeout: 60000}}
	h := NewWebAuthnHandler(stub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)

	r := gin.New()
	r.POST("/begin", h.RegistrationBegin)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/begin", postJSONBody(map[string]any{"displayName": "Latch account 2 · Family multisig"})), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"displayName":"Latch account 2 · Family multisig"`)
	assert.Contains(t, w.Body.String(), `"name":"Latch account 2 · Family multisig"`)
}

func TestRegistrationBegin_FallbackDisplayNameIsUnique(t *testing.T) {
	stub := &stubWebauthn{beginRegOpts: webapp.RegistrationOptions{Challenge: "chal", RPID: "latch.finance", UserID: "uid-b64", Timeout: 60000}}
	h := NewWebAuthnHandler(stub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)

	r := gin.New()
	r.POST("/begin", h.RegistrationBegin)

	var bodies []string
	for range 2 {
		req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/begin", nil), "user-1")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		assert.NotContains(t, w.Body.String(), `"name":"Latch User"`)
		bodies = append(bodies, w.Body.String())
	}
	assert.NotEqual(t, bodies[0], bodies[1])
}

func TestRegistrationBegin_IncludesExcludeCredentials(t *testing.T) {
	stub := &stubWebauthn{beginRegOpts: webapp.RegistrationOptions{
		Challenge:          "chal",
		RPID:               "latch.finance",
		UserID:             "uid-b64",
		ExcludeCredentials: []string{"cred-existing"},
		Timeout:            60000,
	}}
	h := NewWebAuthnHandler(stub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)

	r := gin.New()
	r.POST("/begin", h.RegistrationBegin)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/begin", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"excludeCredentials":[{"id":"cred-existing","type":"public-key"}]`)
}

func TestRegistrationBegin_OmitsExcludeCredentialsWhenEmpty(t *testing.T) {
	stub := &stubWebauthn{beginRegOpts: webapp.RegistrationOptions{Challenge: "chal", RPID: "latch.finance", UserID: "uid-b64", Timeout: 60000}}
	h := NewWebAuthnHandler(stub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)

	r := gin.New()
	r.POST("/begin", h.RegistrationBegin)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/begin", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.NotContains(t, w.Body.String(), "excludeCredentials")
}

func TestRegistrationBegin_ConflictingExtensionID(t *testing.T) {
	h := NewWebAuthnHandler(&stubWebauthn{}, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/begin", h.RegistrationBegin)

	req := httptest.NewRequest(http.MethodPost, "/begin", postJSONBody(map[string]any{"chromeExtensionId": "abcdefghijklmnopabcdefghijklmnop"}))
	req.Header.Set("X-Latch-Chrome-Extension-Id", "ponmlkjihgfedcbaponmlkjihgfedcba")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestRegistrationBegin_ServiceError(t *testing.T) {
	h := NewWebAuthnHandler(&stubWebauthn{beginRegErr: assertErr}, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/begin", h.RegistrationBegin)

	req := httptest.NewRequest(http.MethodPost, "/begin", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// ── RegistrationFinish ───────────────────────────────────────────────────────

func validFinishRegistrationBody() map[string]any {
	return map[string]any{
		"response": map[string]any{
			"id":    "cred-id",
			"rawId": base64.RawURLEncoding.EncodeToString([]byte("cred-id")),
			"response": map[string]any{
				"clientDataJSON":    base64.RawURLEncoding.EncodeToString([]byte(`{"type":"webauthn.create"}`)),
				"attestationObject": base64.RawURLEncoding.EncodeToString([]byte("attobj")),
			},
			"type": "public-key",
		},
	}
}

func TestRegistrationFinish_Success(t *testing.T) {
	webauthnStub := &stubWebauthn{finishRegCred: webapp.RegisteredCredential{CredentialID: "cred-b64"}}
	smartAccountStub := &stubSmartAccount{
		deployKeyDataHex:          "aabb",
		deploySaltHex:             "ccdd",
		deploySmartAccountAddress: "CADDRESS",
		deployDeployed:            true,
		deployAlreadyDeployed:     false,
	}
	h := NewWebAuthnHandler(webauthnStub, smartAccountStub, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.RegistrationFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishRegistrationBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"smartAccountAddress":"CADDRESS"`)
	assert.Contains(t, w.Body.String(), `"deployed":true`)
	assert.Contains(t, w.Body.String(), `"determinismCheck"`)
}

func TestRegistrationFinish_RegistersRecoveryIndex(t *testing.T) {
	credStub := &stubCredentialIndex{}
	smartAccountStub := &stubSmartAccount{
		deployKeyDataHex:          "aabb",
		deploySmartAccountAddress: "CADDRESS",
		deployDeployed:            true,
	}
	h := NewWebAuthnHandler(&stubWebauthn{}, smartAccountStub, &stubAccounts{}, credStub, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.RegistrationFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishRegistrationBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.True(t, credStub.called, "recovery index should be written after a successful deploy")
	assert.Equal(t, "aabb", credStub.gotKeyDataHex)
	assert.Equal(t, "CADDRESS", credStub.gotAddress)
}

func TestRegistrationFinish_PersistsDisplayNameAndSeq(t *testing.T) {
	credStub := &stubCredentialIndex{}
	smartAccountStub := &stubSmartAccount{
		deployKeyDataHex:          "aabb",
		deploySmartAccountAddress: "CADDRESS",
		deployDeployed:            true,
	}
	h := NewWebAuthnHandler(&stubWebauthn{}, smartAccountStub, &stubAccounts{}, credStub, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.RegistrationFinish)

	body := validFinishRegistrationBody()
	body["displayName"] = "Savings (Latch 2)"
	body["seq"] = 2
	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(body)), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "Savings (Latch 2)", credStub.gotLabel)
	assert.Equal(t, int32(2), credStub.gotSeq)
}

func TestRegistrationFinish_OmittedDisplayNameAndSeqDefaultToEmpty(t *testing.T) {
	credStub := &stubCredentialIndex{}
	smartAccountStub := &stubSmartAccount{deploySmartAccountAddress: "CADDRESS", deployDeployed: true}
	h := NewWebAuthnHandler(&stubWebauthn{}, smartAccountStub, &stubAccounts{}, credStub, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.RegistrationFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishRegistrationBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "", credStub.gotLabel)
	assert.Equal(t, int32(0), credStub.gotSeq)
}

func TestRegistrationFinish_TrimsAndCapsDisplayName(t *testing.T) {
	credStub := &stubCredentialIndex{}
	smartAccountStub := &stubSmartAccount{deploySmartAccountAddress: "CADDRESS", deployDeployed: true}
	h := NewWebAuthnHandler(&stubWebauthn{}, smartAccountStub, &stubAccounts{}, credStub, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.RegistrationFinish)

	body := validFinishRegistrationBody()
	body["displayName"] = "  " + strings.Repeat("x", 300) + "  "
	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(body)), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Len(t, credStub.gotLabel, 256)
}

// ── AttachSignerFinish ───────────────────────────────────────────────────────

func TestAttachSignerFinish_Success(t *testing.T) {
	webauthnStub := &stubWebauthn{finishRegCred: webapp.RegisteredCredential{CredentialID: "cred-b-b64"}}
	signerStub := &stubAccountSigner{callerOwns: true}
	notif := &stubNotification{}
	h := NewWebAuthnHandler(webauthnStub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, signerStub, &stubSessionIssuer{}, &stubAudit{}, notif, testCfg(), false)
	r := gin.New()
	r.POST("/accounts/:smartAccountAddress/signers/passkey/register", h.AttachSignerFinish)

	body := validFinishRegistrationBody()
	body["displayName"] = "Backup (Latch 2)"
	body["callerCredentialId"] = "cred-caller"
	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/accounts/CADDR/signers/passkey/register", postJSONBody(body)), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"attached":true`)
	assert.Contains(t, w.Body.String(), `"deployed":false`)
	assert.Contains(t, w.Body.String(), `"signerOnChain":false`)
	assert.Equal(t, "CADDR", signerStub.gotAttachAddress)
	assert.Equal(t, "cred-b-b64", signerStub.gotAttachCredentialID)
	assert.Equal(t, "Backup (Latch 2)", signerStub.gotAttachLabel)
	assert.Equal(t, 1, notif.notifyN)
	assert.Equal(t, "signer_attached", notif.gotRecord.Type)
}

// validAttachSignerBody is validFinishRegistrationBody plus the proved
// caller credential AttachSignerFinish now requires
// (LATCH_BACKEND_SIGNER_IDENTITY.md §3).
func validAttachSignerBody() map[string]any {
	body := validFinishRegistrationBody()
	body["callerCredentialId"] = "cred-caller"
	return body
}

func TestAttachSignerFinish_NotASigner(t *testing.T) {
	signerStub := &stubAccountSigner{callerOwns: false}
	h := NewWebAuthnHandler(&stubWebauthn{}, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, signerStub, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/accounts/:smartAccountAddress/signers/passkey/register", h.AttachSignerFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/accounts/CADDR/signers/passkey/register", postJSONBody(validAttachSignerBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
}

func TestAttachSignerFinish_UnknownAccount(t *testing.T) {
	signerStub := &stubAccountSigner{callerOwnsErr: webapp.ErrAccountSignerUnknownAccount}
	h := NewWebAuthnHandler(&stubWebauthn{}, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, signerStub, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/accounts/:smartAccountAddress/signers/passkey/register", h.AttachSignerFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/accounts/CADDR/signers/passkey/register", postJSONBody(validAttachSignerBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestAttachSignerFinish_VerificationFailure(t *testing.T) {
	webauthnStub := &stubWebauthn{finishRegErr: assertErr}
	signerStub := &stubAccountSigner{callerOwns: true}
	h := NewWebAuthnHandler(webauthnStub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, signerStub, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/accounts/:smartAccountAddress/signers/passkey/register", h.AttachSignerFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/accounts/CADDR/signers/passkey/register", postJSONBody(validAttachSignerBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestAttachSignerFinish_AttachError(t *testing.T) {
	webauthnStub := &stubWebauthn{finishRegCred: webapp.RegisteredCredential{CredentialID: "cred-b-b64"}}
	signerStub := &stubAccountSigner{callerOwns: true, attachErr: assertErr}
	h := NewWebAuthnHandler(webauthnStub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, signerStub, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/accounts/:smartAccountAddress/signers/passkey/register", h.AttachSignerFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/accounts/CADDR/signers/passkey/register", postJSONBody(validAttachSignerBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestRegistrationFinish_RecoveryIndexErrorDoesNotFailRequest(t *testing.T) {
	credStub := &stubCredentialIndex{err: assertErr}
	smartAccountStub := &stubSmartAccount{deploySmartAccountAddress: "CADDRESS", deployDeployed: true}
	h := NewWebAuthnHandler(&stubWebauthn{}, smartAccountStub, &stubAccounts{}, credStub, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.RegistrationFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishRegistrationBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
}

func TestRegistrationFinish_InvalidBody(t *testing.T) {
	h := NewWebAuthnHandler(&stubWebauthn{}, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.RegistrationFinish)

	req := httptest.NewRequest(http.MethodPost, "/finish", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestRegistrationFinish_InvalidRawIDEncoding(t *testing.T) {
	h := NewWebAuthnHandler(&stubWebauthn{}, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.RegistrationFinish)

	body := validFinishRegistrationBody()
	body["response"].(map[string]any)["rawId"] = "not-valid-base64url!!"
	req := httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(body))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestRegistrationFinish_VerificationFailure(t *testing.T) {
	h := NewWebAuthnHandler(&stubWebauthn{finishRegErr: assertErr}, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.RegistrationFinish)

	req := httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishRegistrationBody()))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestRegistrationFinish_DeployError(t *testing.T) {
	h := NewWebAuthnHandler(&stubWebauthn{}, &stubSmartAccount{deployErr: assertErr}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.RegistrationFinish)

	req := httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishRegistrationBody()))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// ── AuthenticationBegin ──────────────────────────────────────────────────────

func TestAuthenticationBegin_Success(t *testing.T) {
	stub := &stubWebauthn{beginAuthOpts: webapp.AuthenticationOptions{Challenge: "chal", RPID: "latch.finance", AllowedCredentials: []string{"cred-1"}, Timeout: 60000}}
	h := NewWebAuthnHandler(stub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/begin", h.AuthenticationBegin)

	req := httptest.NewRequest(http.MethodPost, "/begin", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"challenge":"chal"`)
	assert.Contains(t, w.Body.String(), `"allowCredentials":[{"id":"cred-1","type":"public-key"}]`)
}

// A response with allowCredentials: [] blocks discoverable login — Chrome
// treats an empty array as "allow nobody" even when GPM has Latch
// passkeys. Zero credentials must omit the field entirely.
func TestAuthenticationBegin_NoCredentials_OmitsAllowCredentials(t *testing.T) {
	stub := &stubWebauthn{beginAuthOpts: webapp.AuthenticationOptions{Challenge: "chal", RPID: "latch.finance", Timeout: 60000}}
	h := NewWebAuthnHandler(stub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/begin", h.AuthenticationBegin)

	req := httptest.NewRequest(http.MethodPost, "/begin", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.NotContains(t, w.Body.String(), "allowCredentials")
}

// ── AuthenticationFinish ─────────────────────────────────────────────────────

func validFinishAuthenticationBody() map[string]any {
	return map[string]any{
		"response": map[string]any{
			"id":    "cred-id",
			"rawId": base64.RawURLEncoding.EncodeToString([]byte("cred-id")),
			"response": map[string]any{
				"clientDataJSON":    base64.RawURLEncoding.EncodeToString([]byte(`{"type":"webauthn.get"}`)),
				"authenticatorData": base64.RawURLEncoding.EncodeToString([]byte("authdata")),
				"signature":         base64.RawURLEncoding.EncodeToString([]byte("sig")),
			},
			"type": "public-key",
		},
	}
}

func TestAuthenticationFinish_Success(t *testing.T) {
	stub := &stubWebauthn{finishAuthCred: webapp.AuthenticatedCredential{CredentialID: "cred-b64", UserID: "user-1"}}
	smartAccountStub := &stubSmartAccount{
		getByCredentialIDAddress:  "CADDRESS",
		getByCredentialIDKeyData:  "aabb",
		getByCredentialIDDeployed: true,
	}
	accountsStub := &stubAccounts{accounts: []webapp.Account{{SmartAccountAddress: "CADDRESS", CredentialID: "cred-b64", Deployed: true}}}
	issuer := &stubSessionIssuer{}
	h := NewWebAuthnHandler(stub, smartAccountStub, accountsStub, &stubCredentialIndex{}, &stubAccountSigner{}, issuer, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.AuthenticationFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishAuthenticationBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"activeCredentialId":"cred-b64"`)
	assert.Contains(t, w.Body.String(), `"smartAccountAddress":"CADDRESS"`)
	assert.Contains(t, w.Body.String(), `"keyDataHex":"aabb"`)
	assert.Contains(t, w.Body.String(), `"accounts":[{`)
	// Cookie user already matches the credential's owner — no session switch.
	assert.Zero(t, issuer.calls)
	assert.Empty(t, w.Result().Cookies())
}

// TestAuthenticationFinish_SwitchesSessionToCredentialOwner: the verified
// assertion resolves to a different user than the "sid" cookie names, so the
// handler re-issues the session cookie for the credential's owner.
func TestAuthenticationFinish_SwitchesSessionToCredentialOwner(t *testing.T) {
	stub := &stubWebauthn{finishAuthCred: webapp.AuthenticatedCredential{CredentialID: "cred-b64", UserID: "owner-9"}}
	smartAccountStub := &stubSmartAccount{getByCredentialIDAddress: "CADDRESS", getByCredentialIDKeyData: "aabb"}
	issuer := &stubSessionIssuer{session: webapp.Session{ID: "new-sid-123", UserID: "owner-9"}}
	h := NewWebAuthnHandler(stub, smartAccountStub, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, issuer, &stubAudit{}, &stubNotification{}, testCfg(), true)
	r := gin.New()
	r.POST("/finish", h.AuthenticationFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishAuthenticationBody())), "stale-cookie-user")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, 1, issuer.calls)
	assert.Equal(t, "owner-9", issuer.gotUser)
	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(t, "sid", cookies[0].Name)
	assert.Equal(t, "new-sid-123", cookies[0].Value)
	assert.True(t, cookies[0].Secure) // crossSiteCookies = true
}

func TestAuthenticationFinish_SessionIssueError(t *testing.T) {
	stub := &stubWebauthn{finishAuthCred: webapp.AuthenticatedCredential{CredentialID: "cred-b64", UserID: "owner-9"}}
	issuer := &stubSessionIssuer{err: assertErr}
	h := NewWebAuthnHandler(stub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, issuer, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.AuthenticationFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishAuthenticationBody())), "stale-cookie-user")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestAuthenticationFinish_SmartAccountLookupError(t *testing.T) {
	// The passkey's own key data can't be found either, so nothing about it
	// is known: still a 500.
	stub := &stubWebauthn{finishAuthCred: webapp.AuthenticatedCredential{CredentialID: "cred-b64", UserID: "user-1"}, keyDataHexErr: assertErr}
	smartAccountStub := &stubSmartAccount{getByCredentialIDErr: assertErr}
	// Both the primary smart_accounts lookup and the account_signers
	// fallback (R15) must miss for this to be a genuine "no mapping" case.
	h := NewWebAuthnHandler(stub, smartAccountStub, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{resolveByCredentialErr: assertErr}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.AuthenticationFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishAuthenticationBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestAuthenticationFinish_BackupSignerFallback(t *testing.T) {
	stub := &stubWebauthn{
		finishAuthCred: webapp.AuthenticatedCredential{CredentialID: "cred-b-b64", UserID: "user-1"},
		keyDataHex:     "aabbccdd",
	}
	smartAccountStub := &stubSmartAccount{getByCredentialIDErr: assertErr}
	accountSignerStub := &stubAccountSigner{resolveByCredentialAddr: "CADDRESS"}
	h := NewWebAuthnHandler(stub, smartAccountStub, &stubAccounts{}, &stubCredentialIndex{}, accountSignerStub, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.AuthenticationFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishAuthenticationBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"smartAccountAddress":"CADDRESS"`)
	assert.Contains(t, w.Body.String(), `"keyDataHex":"aabbccdd"`)
	assert.Contains(t, w.Body.String(), `"activeCredentialId":"cred-b-b64"`)
}

func TestAuthenticationFinish_BackupSignerFallbackKeyDataError(t *testing.T) {
	stub := &stubWebauthn{
		finishAuthCred: webapp.AuthenticatedCredential{CredentialID: "cred-b-b64", UserID: "user-1"},
		keyDataHexErr:  assertErr,
	}
	smartAccountStub := &stubSmartAccount{getByCredentialIDErr: assertErr}
	accountSignerStub := &stubAccountSigner{resolveByCredentialAddr: "CADDRESS"}
	h := NewWebAuthnHandler(stub, smartAccountStub, &stubAccounts{}, &stubCredentialIndex{}, accountSignerStub, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.AuthenticationFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishAuthenticationBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestAuthenticationFinish_InvalidSignatureEncoding(t *testing.T) {
	h := NewWebAuthnHandler(&stubWebauthn{}, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.AuthenticationFinish)

	body := validFinishAuthenticationBody()
	body["response"].(map[string]any)["response"].(map[string]any)["signature"] = "not-valid!!"
	req := httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(body))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestAuthenticationFinish_VerificationFailure(t *testing.T) {
	h := NewWebAuthnHandler(&stubWebauthn{finishAuthErr: assertErr}, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.AuthenticationFinish)

	req := httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishAuthenticationBody()))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

// ── Credentials ──────────────────────────────────────────────────────────────

func TestCredentials_Success(t *testing.T) {
	stub := &stubWebauthn{credentials: []webapp.CredentialSummary{{CredentialID: "cred-1", CreatedAt: 123}}}
	h := NewWebAuthnHandler(stub, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.GET("/credentials", h.Credentials)

	req := withSessionUserID(httptest.NewRequest(http.MethodGet, "/credentials", nil), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"cred-1"`)
}

func TestCredentials_ServiceError(t *testing.T) {
	h := NewWebAuthnHandler(&stubWebauthn{credentialsErr: assertErr}, &stubSmartAccount{}, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.GET("/credentials", h.Credentials)

	req := httptest.NewRequest(http.MethodGet, "/credentials", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// TestAuthenticationFinish_PasskeyWithNoPersonalWallet: a passkey made only to
// join a multisig owns no personal wallet. Login succeeds with a null address
// and the passkey's own key (backend guide F9).
func TestAuthenticationFinish_PasskeyWithNoPersonalWallet(t *testing.T) {
	stub := &stubWebauthn{finishAuthCred: webapp.AuthenticatedCredential{CredentialID: "cred-b64", UserID: "user-1"}, keyDataHex: "04aabb"}
	smartAccountStub := &stubSmartAccount{getByCredentialIDErr: assertErr}
	h := NewWebAuthnHandler(stub, smartAccountStub, &stubAccounts{}, &stubCredentialIndex{}, &stubAccountSigner{resolveByCredentialErr: assertErr}, &stubSessionIssuer{}, &stubAudit{}, &stubNotification{}, testCfg(), false)
	r := gin.New()
	r.POST("/finish", h.AuthenticationFinish)

	req := withSessionUserID(httptest.NewRequest(http.MethodPost, "/finish", postJSONBody(validFinishAuthenticationBody())), "user-1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	assert.Contains(t, body, `"smartAccountAddress":null`)
	assert.Contains(t, body, `"keyDataHex":"04aabb"`)
	assert.Contains(t, body, `"deployed":false`)
	assert.Contains(t, body, `"activeCredentialId":"cred-b64"`)
}

package webapp

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	sqlmock "github.com/DATA-DOG/go-sqlmock"
	"github.com/google/uuid"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newMockMultisigAccountsService(t *testing.T, factory smartAccountFactory) (*MultisigAccountsService, sqlmock.Sqlmock) {
	t.Helper()
	sqlDB, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { sqlDB.Close() })
	q := db.New(sqlDB)
	return NewMultisigAccountsService(sqlDB, q, factory, &fakeMultisigChain{}), mock
}

// fakeMultisigChain returns a fixed chain read.
type fakeMultisigChain struct {
	cfg MultisigChainConfig
	err error
}

func (f *fakeMultisigChain) Read(_ context.Context, _ string) (MultisigChainConfig, error) {
	return f.cfg, f.err
}

// chainWith builds a chain config whose Default rule holds owners, with threshold.
func chainWith(t *testing.T, threshold uint32, owners ...MultisigOwner) *fakeMultisigChain {
	t.Helper()
	return &fakeMultisigChain{cfg: MultisigChainConfig{RuleID: 0, Threshold: threshold, Owners: owners}}
}

func webauthnOwner(t *testing.T, keyDataHex string) MultisigOwner {
	t.Helper()
	raw, err := hex.DecodeString(keyDataHex)
	require.NoError(t, err)
	return MultisigOwner{
		SignerKey: OwnerKindWebauthn + ":" + strings.ToLower(keyDataHex), Kind: OwnerKindWebauthn,
		KeyDataHex: strings.ToLower(keyDataHex), CredentialID: base64.RawURLEncoding.EncodeToString(raw[65:]),
	}
}

func delegatedOwner(g string) MultisigOwner {
	return MultisigOwner{SignerKey: OwnerKindDelegated + ":" + g, Kind: OwnerKindDelegated, GAddress: g}
}

func TestValidateSignerInits(t *testing.T) {
	validG := randomGAddress(t)
	validWA := testWebauthnKeyDataHex()

	tests := []struct {
		name      string
		threshold int
		signers   []MultisigSignerInit
		wantErr   error
	}{
		{"valid", 2, []MultisigSignerInit{{Type: "delegated", GAddress: validG}, {Type: "webauthn", KeyDataHex: validWA}}, nil},
		{"threshold zero", 0, []MultisigSignerInit{{Type: "delegated", GAddress: validG}, {Type: "webauthn", KeyDataHex: validWA}}, ErrMultisigAccountSignerValidation},
		{"too few signers", 1, []MultisigSignerInit{{Type: "delegated", GAddress: validG}}, ErrMultisigAccountSignerValidation},
		{"threshold exceeds signers", 3, []MultisigSignerInit{{Type: "delegated", GAddress: validG}, {Type: "webauthn", KeyDataHex: validWA}}, ErrMultisigAccountSignerValidation},
		{"invalid signer", 2, []MultisigSignerInit{{Type: "delegated", GAddress: "bad"}, {Type: "webauthn", KeyDataHex: validWA}}, ErrMultisigAccountSignerValidation},
		{"duplicate signer", 2, []MultisigSignerInit{{Type: "delegated", GAddress: validG}, {Type: "delegated", GAddress: validG}}, ErrMultisigAccountDuplicateSigner},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSignerInits(tc.threshold, tc.signers)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestCanonicalizeSignerInits(t *testing.T) {
	gA := randomGAddress(t)
	gB := randomGAddress(t)
	keyA := "04" + repeatHex("11", 64) + "01"
	keyB := "04" + repeatHex("22", 64) + "02"

	signers := []MultisigSignerInit{
		{Type: "webauthn", KeyDataHex: keyB},
		{Type: "delegated", GAddress: gB},
		{Type: "webauthn", KeyDataHex: keyA},
		{Type: "delegated", GAddress: gA},
	}
	sorted := canonicalizeSignerInits(signers)
	require.Len(t, sorted, 4)
	assert.Equal(t, "delegated", sorted[0].Type)
	assert.Equal(t, "delegated", sorted[1].Type)
	assert.Less(t, sorted[0].GAddress, sorted[1].GAddress)
	assert.Equal(t, "webauthn", sorted[2].Type)
	assert.Equal(t, "webauthn", sorted[3].Type)
}

func repeatHex(pair string, n int) string {
	out := ""
	for range n {
		out += pair
	}
	return out
}

func TestDraftParams(t *testing.T) {
	validG1 := randomGAddress(t)
	validG2 := randomGAddress(t)
	predicted := testContractAddress(t)

	t.Run("success generates salt when omitted", func(t *testing.T) {
		factory := &fakeSmartAccountFactory{predictFn: func(ctx context.Context, params xdr.ScVal) (string, error) { return predicted, nil }}
		svc, _ := newMockMultisigAccountsService(t, factory)

		addr, saltHex, paramsB64, signers, err := svc.DraftParams(context.Background(), 2,
			[]MultisigSignerInit{{Type: "delegated", GAddress: validG1}, {Type: "delegated", GAddress: validG2}}, "")
		require.NoError(t, err)
		assert.Equal(t, predicted, addr)
		assert.NotEmpty(t, saltHex)
		assert.NotEmpty(t, paramsB64)
		assert.Len(t, signers, 2)
	})

	t.Run("validation error", func(t *testing.T) {
		svc, _ := newMockMultisigAccountsService(t, nil)
		_, _, _, _, err := svc.DraftParams(context.Background(), 1, []MultisigSignerInit{{Type: "delegated", GAddress: validG1}}, "")
		require.ErrorIs(t, err, ErrMultisigAccountSignerValidation)
	})
}

func TestDeployParams(t *testing.T) {
	validG1 := randomGAddress(t)
	validG2 := randomGAddress(t)
	deployed := testContractAddress(t)

	t.Run("success", func(t *testing.T) {
		factory := &fakeSmartAccountFactory{
			predictFn: func(ctx context.Context, params xdr.ScVal) (string, error) { return deployed, nil },
			deployFn: func(ctx context.Context, params xdr.ScVal, predictedAddress string) (string, bool, error) {
				return deployed, false, nil
			},
		}
		svc, _ := newMockMultisigAccountsService(t, factory)

		addr, predictedAddr, already, paramsB64, signers, err := svc.DeployParams(context.Background(), 2,
			[]MultisigSignerInit{{Type: "delegated", GAddress: validG1}, {Type: "delegated", GAddress: validG2}}, "aabbcc")
		require.NoError(t, err)
		assert.Equal(t, deployed, addr)
		assert.Equal(t, deployed, predictedAddr)
		assert.False(t, already)
		assert.NotEmpty(t, paramsB64)
		assert.Len(t, signers, 2)
	})

	t.Run("missing salt", func(t *testing.T) {
		svc, _ := newMockMultisigAccountsService(t, nil)
		_, _, _, _, _, err := svc.DeployParams(context.Background(), 2,
			[]MultisigSignerInit{{Type: "delegated", GAddress: validG1}, {Type: "delegated", GAddress: validG2}}, "")
		require.ErrorIs(t, err, ErrMultisigAccountSignerValidation)
	})
}

func TestMultisigListAccounts_Success(t *testing.T) {
	userID := uuid.New()
	otherMemberID := uuid.New()
	accountID := uuid.New()
	addr := testContractAddress(t)

	svc, mock := newMockMultisigAccountsService(t, nil)
	mock.ExpectQuery("SELECT (.+) FROM webapp.multisig_accounts").
		WillReturnRows(sqlmock.NewRows([]string{"id", "smart_account_address", "threshold", "account_salt_hex", "created_at", "proposal_count"}).
			AddRow(accountID, addr, 2, "aabb", 1000, 3))
	mock.ExpectQuery("SELECT (.+) FROM webapp.multisig_members").
		WillReturnRows(sqlmock.NewRows(multisigMemberColumns).
			AddRow(otherMemberID, accountID, "webauthn", "m1", "04ab", "cred1", nil, 1000, nil).
			AddRow(uuid.New(), accountID, "delegated", "m2", nil, nil, randomGAddress(t), 1000, userID))

	accounts, err := svc.ListAccounts(context.Background(), userID.String())
	require.NoError(t, err)
	require.Len(t, accounts, 1)
	assert.Equal(t, int64(3), accounts[0].ProposalCount)
	require.Len(t, accounts[0].Members, 2)
	assert.True(t, accounts[0].Members[0].HasKeyData)
	// The caller's own member row (matched by user_id) resolves as MemberID —
	// this is the field the extension needs for proposal approvals.
	assert.Equal(t, accounts[0].Members[1].ID, accounts[0].MemberID)
	assert.NotEqual(t, otherMemberID.String(), accounts[0].MemberID)
}

func TestRegisterAccount(t *testing.T) {
	userID := uuid.New()
	addr := testContractAddress(t)
	validG1 := randomGAddress(t)
	keyData := testWebauthnKeyDataHex()
	passkey := webauthnOwner(t, keyData)

	members := []RegisterMemberInput{
		{Type: "delegated", GAddress: validG1},
		{Type: "webauthn", KeyDataHex: keyData, CredentialID: passkey.CredentialID},
	}
	withChain := func(t *testing.T, chain *fakeMultisigChain) (*MultisigAccountsService, sqlmock.Sqlmock) {
		t.Helper()
		svc, mock := newMockMultisigAccountsService(t, nil)
		svc.chain = chain
		return svc, mock
	}

	t.Run("records the chain's threshold and links the caller's passkey", func(t *testing.T) {
		svc, mock := withChain(t, chainWith(t, 2, delegatedOwner(validG1), passkey))
		mock.ExpectQuery("SELECT (.+) FROM webapp.webauthn_credentials").
			WillReturnRows(sqlmock.NewRows([]string{"id", "credential_id", "created_at"}).AddRow(uuid.New(), passkey.CredentialID, 1000))
		mock.ExpectBegin()
		// The caller asks for threshold 1; the chain says 2, and 2 is stored.
		mock.ExpectQuery("INSERT INTO webapp.multisig_accounts").
			WithArgs(sqlmock.AnyArg(), userID, addr, int32(2), "aabbcc", sqlmock.AnyArg()).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(uuid.New()))
		mock.ExpectQuery("INSERT INTO webapp.multisig_members").
			WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), "delegated", sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), validG1, sqlmock.AnyArg(), uuid.NullUUID{}).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(uuid.New()))
		mock.ExpectQuery("INSERT INTO webapp.multisig_members").
			WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), "webauthn", sqlmock.AnyArg(), sqlmock.AnyArg(), passkey.CredentialID, sqlmock.AnyArg(), sqlmock.AnyArg(), uuid.NullUUID{UUID: userID, Valid: true}).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(uuid.New()))
		mock.ExpectCommit()

		result, err := svc.RegisterAccount(context.Background(), userID.String(), addr, 1, "aabbcc", members, []string{passkey.CredentialID})
		require.NoError(t, err)
		assert.Equal(t, 2, result.Threshold)
		require.Len(t, result.Members, 2)
		assert.Equal(t, result.Members[1].ID, result.MemberID)
		assert.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("rejects a member who isn't an owner on chain", func(t *testing.T) {
		svc, mock := withChain(t, chainWith(t, 2, delegatedOwner(randomGAddress(t)), passkey))
		_, err := svc.RegisterAccount(context.Background(), userID.String(), addr, 2, "aabbcc", members, []string{passkey.CredentialID})
		require.ErrorIs(t, err, ErrMultisigAccountSignerValidation)
		assert.NoError(t, mock.ExpectationsWereMet(), "nothing may be written")
	})

	t.Run("rejects a session that hasn't proved an owner passkey", func(t *testing.T) {
		svc, mock := withChain(t, chainWith(t, 2, delegatedOwner(validG1), passkey))
		_, err := svc.RegisterAccount(context.Background(), userID.String(), addr, 2, "aabbcc", members, []string{"someone-elses-credential"})
		require.ErrorIs(t, err, ErrMultisigOwnerNotProved)
		assert.NoError(t, mock.ExpectationsWereMet(), "nothing may be written")
	})

	t.Run("a failed chain read is not reported as not-an-owner", func(t *testing.T) {
		svc, _ := withChain(t, &fakeMultisigChain{err: fmt.Errorf("%w: boom", ErrChainUnavailable)})
		_, err := svc.RegisterAccount(context.Background(), userID.String(), addr, 2, "aabbcc", members, []string{passkey.CredentialID})
		require.ErrorIs(t, err, ErrChainUnavailable)
		assert.NotErrorIs(t, err, ErrMultisigOwnerNotProved)
	})

	t.Run("an account that isn't a multisig is rejected", func(t *testing.T) {
		svc, _ := withChain(t, &fakeMultisigChain{err: ErrNotMultisig})
		_, err := svc.RegisterAccount(context.Background(), userID.String(), addr, 2, "aabbcc", members, []string{passkey.CredentialID})
		require.ErrorIs(t, err, ErrMultisigAccountSignerValidation)
	})

	t.Run("too few members", func(t *testing.T) {
		svc, _ := newMockMultisigAccountsService(t, nil)
		_, err := svc.RegisterAccount(context.Background(), userID.String(), addr, 1, "aabbcc", members[:1], nil)
		require.ErrorIs(t, err, ErrMultisigAccountSignerValidation)
	})

	t.Run("missing smart account address", func(t *testing.T) {
		svc, _ := newMockMultisigAccountsService(t, nil)
		_, err := svc.RegisterAccount(context.Background(), userID.String(), "", 2, "aabbcc", members, nil)
		require.ErrorIs(t, err, ErrMultisigAccountSignerValidation)
	})
}

func TestNormalizeCredentialID(t *testing.T) {
	assert.Equal(t, "ab-_cd", normalizeCredentialID("ab+/cd=="))
	assert.Equal(t, normalizeCredentialID("ab-_cd"), normalizeCredentialID("ab+/cd"))
}

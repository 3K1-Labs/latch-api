package webapp

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	sqlmock "github.com/DATA-DOG/go-sqlmock"
	"github.com/google/uuid"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/latch/backend/internal/service"
	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	passkeyA = "04" + strings.Repeat("aa", 65)
	passkeyB = "04" + strings.Repeat("bb", 65)

	sqlGetMember       = regexp.QuoteMeta("FROM webapp.multisig_members\nWHERE id = $1")
	sqlSetThreshold    = regexp.QuoteMeta("UPDATE webapp.multisig_accounts")
	sqlDeleteMember    = regexp.QuoteMeta("DELETE FROM webapp.multisig_members")
	sqlUpsertByCred    = regexp.QuoteMeta("ON CONFLICT (multisig_account_id, credential_id)")
	sqlUpsertByGAddres = regexp.QuoteMeta("ON CONFLICT (multisig_account_id, g_address)")
)

type multisigChangeFixture struct {
	svc       *MultisigProposalService
	chain     *ruleChain
	mock      sqlmock.Sqlmock
	account   db.WebappMultisigAccount
	threshold string
	verifier  string
}

// newMultisigChangeFixture is a 2-signer account (passkey A, delegated G)
// whose Default rule 0 carries the threshold policy at threshold 1.
func newMultisigChangeFixture(t *testing.T) *multisigChangeFixture {
	t.Helper()
	f := &multisigChangeFixture{threshold: testContractAddress(t), verifier: testContractAddress(t)}
	address := testContractAddress(t)
	f.account = db.WebappMultisigAccount{ID: uuid.New(), SmartAccountAddress: address}
	f.chain = &ruleChain{t: t, account: address, policyReads: map[string]xdr.ScVal{}}
	f.chain.latestLedgerFn = func(context.Context, string) (int64, error) { return testLedger, nil }
	f.setRule(t, 2)
	f.chain.policyReads["get_threshold:0"] = scU32(1)

	registry, err := NewPolicyRegistry(map[PolicyKind]string{PolicyThreshold: f.threshold})
	require.NoError(t, err)
	kp, err := keypair.Random()
	require.NoError(t, err)
	bundler, err := NewBundlerService(kp.Seed(), "")
	require.NoError(t, err)
	sqlDB, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	f.mock = mock
	f.svc = NewMultisigProposalService(f.chain, bundler, NewContextRulesService(f.chain, "https://rpc.example.com"), nil, nil,
		db.New(sqlDB), "https://rpc.example.com", testPassphrase, f.verifier, registry)
	return f
}

// setRule writes rule 0 with the first n of [passkey A, delegated G].
func (f *multisigChangeFixture) setRule(t *testing.T, n int) {
	t.Helper()
	keyA, err := hex.DecodeString(passkeyA)
	require.NoError(t, err)
	signers := []xdr.ScVal{externalSignerScVal(t, f.verifier, keyA), delegatedSignerScVal(t, testGAddress)}[:n]
	ids := []xdr.ScVal{scU32(10), scU32(11)}[:n]
	policy, err := scAddress(f.threshold)
	require.NoError(t, err)
	f.chain.rules = map[uint32]xdr.ScVal{0: withRuleFields(buildTestRuleScVal("multisig", true, "", signers...),
		scMapEntry("signer_ids", scVec(ids...)), scMapEntry("policies", scVec(policy)))}
}

func (f *multisigChangeFixture) memberRow(id uuid.UUID, accountID uuid.UUID, memberType, key, g string) *sqlmock.Rows {
	nullable := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	return sqlmock.NewRows([]string{"id", "multisig_account_id", "member_type", "label", "key_data_hex", "credential_id", "g_address", "created_at", "user_id"}).
		AddRow(id, accountID, memberType, nil, nullable(key), nil, nullable(g), int64(0), nil)
}

func TestMultisigSetThreshold(t *testing.T) {
	ctx := context.Background()
	f := newMultisigChangeFixture(t)

	op, err := f.svc.buildSetThresholdOperation(ctx, f.account.SmartAccountAddress, 2)
	require.NoError(t, err)
	assert.Equal(t, f.threshold, op.TargetContractID, "the policy is called, not the account")
	assert.Equal(t, "set_threshold", string(op.HostFunction.InvokeContract.FunctionName))
	assert.JSONEq(t, `{"threshold":2}`, op.ParamsJSON)

	rebuilt, err := f.svc.reconstructRuleChange(ctx, f.account, MultisigOpSetThreshold, op.ParamsJSON)
	require.NoError(t, err)
	assert.Equal(t, op.ParamsJSON, rebuilt.ParamsJSON)

	for name, threshold := range map[string]uint32{"zero": 0, "above signers": 3, "unchanged": 1} {
		_, err := f.svc.buildSetThresholdOperation(ctx, f.account.SmartAccountAddress, threshold)
		require.ErrorIs(t, err, ErrMultisigRuleChangeInvalid, name)
	}

	delete(f.chain.policyReads, "get_threshold:0")
	_, err = f.svc.buildSetThresholdOperation(ctx, f.account.SmartAccountAddress, 2)
	require.ErrorContains(t, err, "read current threshold")
}

func TestMultisigRule_Lookup(t *testing.T) {
	ctx := context.Background()

	t.Run("no threshold policy deployed", func(t *testing.T) {
		f := newMultisigChangeFixture(t)
		f.svc.registry = &PolicyRegistry{}
		_, err := f.svc.buildSetThresholdOperation(ctx, f.account.SmartAccountAddress, 2)
		require.ErrorIs(t, err, ErrPolicyNotAvailable)
	})
	t.Run("no rule carries the policy", func(t *testing.T) {
		f := newMultisigChangeFixture(t)
		f.chain.rules = map[uint32]xdr.ScVal{0: buildTestRuleScVal("default", true, ""), 1: buildTestRuleScVal("send", false, testContractAddress(t))}
		_, err := f.svc.buildAddSignerOperation(ctx, f.account.SmartAccountAddress, NewMultisigMember{MemberType: "delegated", GAddress: testGAddress})
		require.ErrorIs(t, err, ErrMultisigNoContextRule)
	})
	t.Run("rule read fails", func(t *testing.T) {
		f := newMultisigChangeFixture(t)
		f.chain.readErr = errors.New("rpc down")
		_, err := f.svc.buildSetThresholdOperation(ctx, f.account.SmartAccountAddress, 2)
		require.ErrorContains(t, err, "list context rules")
	})
}

func TestMultisigAddSigner(t *testing.T) {
	ctx := context.Background()
	f := newMultisigChangeFixture(t)
	account := f.account.SmartAccountAddress
	g2 := keypair.MustRandom().Address()

	op, err := f.svc.buildAddSignerOperation(ctx, account, NewMultisigMember{MemberType: "webauthn", KeyDataHex: passkeyB, CredentialID: "cred-b", Label: "Bob"})
	require.NoError(t, err)
	assert.Equal(t, account, op.TargetContractID)
	assert.Equal(t, "add_signer", string(op.HostFunction.InvokeContract.FunctionName))
	rebuilt, err := f.svc.reconstructRuleChange(ctx, f.account, MultisigOpAddSigner, op.ParamsJSON)
	require.NoError(t, err)
	assert.Equal(t, op.ParamsJSON, rebuilt.ParamsJSON)

	_, err = f.svc.buildAddSignerOperation(ctx, account, NewMultisigMember{MemberType: "delegated", GAddress: g2})
	require.NoError(t, err)

	invalid := map[string]NewMultisigMember{
		"passkey without credential": {MemberType: "webauthn", KeyDataHex: passkeyB},
		"bad passkey":                {MemberType: "webauthn", KeyDataHex: "abcd", CredentialID: "c"},
		"bad g-address":              {MemberType: "delegated", GAddress: "nope"},
		"unknown type":               {MemberType: "rsa"},
		"already a signer":           {MemberType: "delegated", GAddress: testGAddress},
		"same passkey":               {MemberType: "webauthn", KeyDataHex: passkeyA, CredentialID: "c"},
	}
	for name, m := range invalid {
		_, err := f.svc.buildAddSignerOperation(ctx, account, m)
		require.ErrorIs(t, err, ErrMultisigRuleChangeInvalid, name)
	}

	t.Run("signer limit", func(t *testing.T) {
		signers := make([]xdr.ScVal, maxRuleSigners)
		for i := range signers {
			signers[i] = delegatedSignerScVal(t, keypair.MustRandom().Address())
		}
		policy, err := scAddress(f.threshold)
		require.NoError(t, err)
		f.chain.rules[0] = withRuleFields(buildTestRuleScVal("multisig", true, "", signers...), scMapEntry("policies", scVec(policy)))
		_, err = f.svc.buildAddSignerOperation(ctx, account, NewMultisigMember{MemberType: "delegated", GAddress: g2})
		require.ErrorIs(t, err, ErrMultisigRuleChangeInvalid)
	})
}

func TestMultisigRemoveSigner(t *testing.T) {
	ctx := context.Background()
	memberID := uuid.New()

	t.Run("builds remove_signer with the chain's signer id", func(t *testing.T) {
		f := newMultisigChangeFixture(t)
		f.mock.ExpectQuery(sqlGetMember).WithArgs(memberID).WillReturnRows(f.memberRow(memberID, f.account.ID, "delegated", "", testGAddress))
		op, err := f.svc.buildRemoveSignerOperation(ctx, f.account, memberID.String())
		require.NoError(t, err)
		assert.Equal(t, "remove_signer", string(op.HostFunction.InvokeContract.FunctionName))
		var p removeSignerParams
		require.NoError(t, json.Unmarshal([]byte(op.ParamsJSON), &p))
		assert.Equal(t, uint32(11), p.SignerID)

		f.mock.ExpectQuery(sqlGetMember).WillReturnRows(f.memberRow(memberID, f.account.ID, "webauthn", passkeyA, ""))
		rebuilt, err := f.svc.reconstructRuleChange(ctx, f.account, MultisigOpRemoveSigner, `{"memberId":"`+memberID.String()+`"}`)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal([]byte(rebuilt.ParamsJSON), &p))
		assert.Equal(t, uint32(10), p.SignerID)
	})

	tests := []struct {
		name    string
		setup   func(f *multisigChangeFixture)
		member  string
		wantErr error
		wantMsg string
	}{
		{"bad member id", nil, "nope", ErrMultisigMissingField, ""},
		{"unknown member", func(f *multisigChangeFixture) {
			f.mock.ExpectQuery(sqlGetMember).WillReturnError(sql.ErrNoRows)
		}, memberID.String(), ErrMultisigApprovalMemberNotFound, ""},
		{"member of another account", func(f *multisigChangeFixture) {
			f.mock.ExpectQuery(sqlGetMember).WillReturnRows(f.memberRow(memberID, uuid.New(), "delegated", "", testGAddress))
		}, memberID.String(), ErrMultisigApprovalMemberNotFound, ""},
		{"member lookup fails", func(f *multisigChangeFixture) {
			f.mock.ExpectQuery(sqlGetMember).WillReturnError(errors.New("db down"))
		}, memberID.String(), nil, "get member"},
		{"signer not on chain", func(f *multisigChangeFixture) {
			f.mock.ExpectQuery(sqlGetMember).WillReturnRows(f.memberRow(memberID, f.account.ID, "webauthn", passkeyB, ""))
		}, memberID.String(), ErrMultisigRuleChangeInvalid, ""},
		{"would break the threshold", func(f *multisigChangeFixture) {
			f.chain.policyReads["get_threshold:0"] = scU32(2)
			f.mock.ExpectQuery(sqlGetMember).WillReturnRows(f.memberRow(memberID, f.account.ID, "delegated", "", testGAddress))
		}, memberID.String(), ErrMultisigRuleChangeInvalid, ""},
		{"threshold read fails", func(f *multisigChangeFixture) {
			delete(f.chain.policyReads, "get_threshold:0")
			f.mock.ExpectQuery(sqlGetMember).WillReturnRows(f.memberRow(memberID, f.account.ID, "delegated", "", testGAddress))
		}, memberID.String(), nil, "read current threshold"},
		{"stored member type is invalid", func(f *multisigChangeFixture) {
			f.mock.ExpectQuery(sqlGetMember).WillReturnRows(f.memberRow(memberID, f.account.ID, "rsa", "", ""))
		}, memberID.String(), ErrMultisigRuleChangeInvalid, ""},
		{"no threshold policy", func(f *multisigChangeFixture) {
			f.svc.registry = &PolicyRegistry{}
			f.mock.ExpectQuery(sqlGetMember).WillReturnRows(f.memberRow(memberID, f.account.ID, "delegated", "", testGAddress))
		}, memberID.String(), ErrPolicyNotAvailable, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newMultisigChangeFixture(t)
			if tc.setup != nil {
				tc.setup(f)
			}
			_, err := f.svc.buildRemoveSignerOperation(ctx, f.account, tc.member)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			} else {
				require.ErrorContains(t, err, tc.wantMsg)
			}
		})
	}
}

func TestReconstructRuleChange_BadParams(t *testing.T) {
	f := newMultisigChangeFixture(t)
	for _, kind := range []string{MultisigOpSetThreshold, MultisigOpAddSigner, MultisigOpRemoveSigner} {
		_, err := f.svc.reconstructRuleChange(context.Background(), f.account, kind, "{")
		require.ErrorContains(t, err, "decode stored operation params", kind)
		require.ErrorContains(t, f.svc.applyRuleChange(context.Background(), f.account, kind, "{"), "decode stored operation params", kind)
	}
	_, err := f.svc.reconstructRuleChange(context.Background(), f.account, "upgrade", "{}")
	require.ErrorIs(t, err, ErrMultisigOperationUnsupported)
}

func TestSettleRuleChange(t *testing.T) {
	ctx := context.Background()
	memberID := uuid.New()
	success := SubmitResult{Status: service.RPCStatusSuccess, Hash: "h"}
	proposal := func(kind, params string) db.WebappMultisigProposal {
		return db.WebappMultisigProposal{ID: uuid.New(), OperationKind: kind, OperationParamsJson: params}
	}

	tests := []struct {
		name    string
		p       db.WebappMultisigProposal
		result  SubmitResult
		expect  func(f *multisigChangeFixture)
		wantErr string
	}{
		{"transfers are not rule changes", proposal("sac_transfer", "{}"), success, nil, ""},
		{"pending leaves rows as they are", proposal(MultisigOpSetThreshold, `{"threshold":2}`), SubmitResult{Status: "PENDING"}, nil, ""},
		{"threshold", proposal(MultisigOpSetThreshold, `{"threshold":2}`), success, func(f *multisigChangeFixture) {
			f.mock.ExpectExec(sqlSetThreshold).WithArgs(f.account.ID, int32(2)).WillReturnResult(sqlmock.NewResult(0, 1))
		}, ""},
		{"threshold write fails", proposal(MultisigOpSetThreshold, `{"threshold":2}`), success, func(f *multisigChangeFixture) {
			f.mock.ExpectExec(sqlSetThreshold).WillReturnError(errors.New("db down"))
		}, "update threshold"},
		{"passkey member", proposal(MultisigOpAddSigner, `{"memberType":"webauthn","keyDataHex":"0xAB","credentialId":"c"}`), success, func(f *multisigChangeFixture) {
			f.mock.ExpectQuery(sqlUpsertByCred).WithArgs(sqlmock.AnyArg(), f.account.ID, "webauthn", nil, "ab", "c", nil, sqlmock.AnyArg(), nil).
				WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(uuid.New()))
		}, ""},
		{"passkey member write fails", proposal(MultisigOpAddSigner, `{"memberType":"webauthn","credentialId":"c"}`), success, func(f *multisigChangeFixture) {
			f.mock.ExpectQuery(sqlUpsertByCred).WillReturnError(errors.New("db down"))
		}, "add member"},
		{"delegated member", proposal(MultisigOpAddSigner, `{"memberType":"delegated","gAddress":"`+testGAddress+`","label":"G"}`), success, func(f *multisigChangeFixture) {
			f.mock.ExpectQuery(sqlUpsertByGAddres).WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(uuid.New()))
		}, ""},
		{"delegated member write fails", proposal(MultisigOpAddSigner, `{"memberType":"delegated","gAddress":"`+testGAddress+`"}`), success, func(f *multisigChangeFixture) {
			f.mock.ExpectQuery(sqlUpsertByGAddres).WillReturnError(errors.New("db down"))
		}, "add member"},
		{"remove member", proposal(MultisigOpRemoveSigner, `{"memberId":"`+memberID.String()+`","signerId":11}`), success, func(f *multisigChangeFixture) {
			f.mock.ExpectExec(sqlDeleteMember).WithArgs(memberID, f.account.ID).WillReturnResult(sqlmock.NewResult(0, 1))
		}, ""},
		{"remove member fails", proposal(MultisigOpRemoveSigner, `{"memberId":"`+memberID.String()+`"}`), success, func(f *multisigChangeFixture) {
			f.mock.ExpectExec(sqlDeleteMember).WillReturnError(errors.New("db down"))
		}, "remove member"},
		{"bad stored member id", proposal(MultisigOpRemoveSigner, `{"memberId":"nope"}`), success, nil, "parse member id"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newMultisigChangeFixture(t)
			if tc.expect != nil {
				tc.expect(f)
			}
			err := f.svc.settleRuleChange(ctx, f.account, tc.p, tc.result)
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantErr)
			}
			require.NoError(t, f.mock.ExpectationsWereMet())
		})
	}
}

func TestCreateProposal_RuleChangeKinds(t *testing.T) {
	userID := uuid.New()
	tests := []struct {
		name    string
		in      func(f *multisigChangeFixture) CreateProposalInput
		wantErr error
	}{
		{"set_threshold", func(f *multisigChangeFixture) CreateProposalInput {
			return CreateProposalInput{SmartAccountAddress: f.account.SmartAccountAddress, OperationKind: MultisigOpSetThreshold, Threshold: 0}
		}, ErrMultisigRuleChangeInvalid},
		{"add_signer", func(f *multisigChangeFixture) CreateProposalInput {
			return CreateProposalInput{SmartAccountAddress: f.account.SmartAccountAddress, OperationKind: MultisigOpAddSigner, NewMember: NewMultisigMember{MemberType: "rsa"}}
		}, ErrMultisigRuleChangeInvalid},
		{"remove_signer", func(f *multisigChangeFixture) CreateProposalInput {
			return CreateProposalInput{SmartAccountAddress: f.account.SmartAccountAddress, OperationKind: MultisigOpRemoveSigner, MemberID: "nope"}
		}, ErrMultisigMissingField},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newMultisigChangeFixture(t)
			f.mock.ExpectQuery("SELECT (.+) FROM webapp.multisig_accounts").
				WillReturnRows(sqlmock.NewRows(multisigAccountColumns).AddRow(f.account.ID, userID, f.account.SmartAccountAddress, 1, "aabb", 1000))
			_, err := f.svc.CreateProposal(context.Background(), userID.String(), tc.in(f), nil)
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestRebuildProposal_RuleChange(t *testing.T) {
	f := newMultisigChangeFixture(t)
	_, err := f.svc.rebuildProposal(context.Background(),
		db.WebappMultisigProposal{OperationKind: MultisigOpSetThreshold, OperationParamsJson: "{"}, f.account)
	require.ErrorContains(t, err, "decode stored operation params")
}

func TestExecuteProposal_RuleChangeBookkeeping(t *testing.T) {
	for _, failWrite := range []bool{false, true} {
		t.Run(map[bool]string{false: "threshold row updated", true: "threshold row write fails"}[failWrite], func(t *testing.T) {
			userID, accountID, proposalID := uuid.New(), uuid.New(), uuid.New()
			smartAccountAddr := testContractAddress(t)
			entryB64, err := xdr.MarshalBase64(sampleAuthEntry(t, smartAccountAddr, 1, 1000, "set_threshold"))
			require.NoError(t, err)

			soroban := &fakeSorobanRPC{latestLedgerFn: func(context.Context, string) (int64, error) { return 500, nil }}
			submitter := &fakeTransactionSubmitter{submitFn: func(context.Context, string, []xdr.SorobanAuthorizationEntry) (SubmitResult, error) {
				return SubmitResult{Hash: "deadbeef", Status: service.RPCStatusSuccess}, nil
			}}
			svc, mock := newMockMultisigProposalService(t, soroban, nil, nil, submitter)
			mock.ExpectQuery("SELECT (.+) FROM webapp.multisig_proposals").
				WillReturnRows(sqlmock.NewRows(multisigProposalColumns).
					AddRow(proposalID, accountID, userID, "C", MultisigOpSetThreshold, `{"threshold":2}`, "tx", `["`+entryB64+`"]`, 0, 0, "d", "p", 100000, "pending", nil, 1000))
			mock.ExpectQuery("SELECT (.+) FROM webapp.multisig_accounts").
				WillReturnRows(sqlmock.NewRows(multisigAccountColumns).AddRow(accountID, userID, smartAccountAddr, 1, "aabb", 1000))
			mock.ExpectQuery("SELECT (.+) FROM webapp.multisig_approvals").
				WillReturnRows(sqlmock.NewRows([]string{"id", "proposal_id", "member_id", "approval_type", "webauthn_sig_data_xdr_hex", "delegated_entry_template_xdr", "delegated_signed_auth_entry_base64", "delegated_signer_address", "created_at", "member_type", "member_key_data_hex", "member_g_address", "member_label"}).
					AddRow(uuid.New(), proposalID, uuid.New(), "webauthn", "aabbcc", nil, nil, nil, 1000, "webauthn", testWebauthnKeyDataHex(), nil, "m1"))
			mock.ExpectExec("UPDATE webapp.multisig_proposals").WillReturnResult(sqlmock.NewResult(0, 1))
			update := mock.ExpectExec(sqlSetThreshold).WithArgs(accountID, int32(2))
			if failWrite {
				update.WillReturnError(errors.New("db down"))
			} else {
				update.WillReturnResult(sqlmock.NewResult(0, 1))
			}

			result, err := svc.ExecuteProposal(context.Background(), userID.String(), proposalID.String())
			assert.Equal(t, "deadbeef", result.Hash, "the landed transaction is always reported")
			if failWrite {
				require.ErrorIs(t, err, ErrMultisigMembersNotUpdated)
			} else {
				require.NoError(t, err)
			}
			require.NoError(t, mock.ExpectationsWereMet())
		})
	}
}

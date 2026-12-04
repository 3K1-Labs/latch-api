package webapp

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"regexp"
	"testing"
	"time"

	sqlmock "github.com/DATA-DOG/go-sqlmock"
	"github.com/google/uuid"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/latch/backend/internal/service"
	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	adminKeyHex   = "aabbccdd"
	sessionKeyHex = "1111111111111111111111111111111111111111111111111111111111111111"
	testLedger    = 1000
)

// ruleChain fakes the account's chain state: its rules, policy reads, the
// latest ledger and the admin-build simulation, routed by function name.
type ruleChain struct {
	fakeSorobanRPC
	t           *testing.T
	account     string
	rules       map[uint32]xdr.ScVal
	policyReads map[string]xdr.ScVal // "fn:ruleID"
	built       []string             // functions simulated as an admin build
	readErr     error
	ledgerErr   error
}

func (c *ruleChain) SimulateTransaction(_ context.Context, _, txXDR string, _ service.RPCResourceConfig) (*service.SimulateResult, error) {
	var env xdr.TransactionEnvelope
	require.NoError(c.t, xdr.SafeUnmarshalBase64(txXDR, &env))
	inv := env.V1.Tx.Operations[0].Body.InvokeHostFunctionOp.HostFunction.InvokeContract
	fn := string(inv.FunctionName)
	result := func(v *xdr.ScVal) (*service.SimulateResult, error) {
		if v == nil {
			return &service.SimulateResult{}, nil
		}
		b64, err := xdr.MarshalBase64(*v)
		require.NoError(c.t, err)
		return &service.SimulateResult{Results: []service.SimResultEntry{{XDR: b64}}}, nil
	}
	switch fn {
	case "get_context_rules_count":
		if c.readErr != nil {
			return nil, c.readErr
		}
		return result(scValPtr(scU32(uint32(len(c.rules)))))
	case "get_context_rule":
		if r, ok := c.rules[uint32(*inv.Args[0].U32)]; ok {
			return result(&r)
		}
		return result(nil)
	case "get_threshold", "get_allowed_fns", "get_spending_limit_data":
		if v, ok := c.policyReads[fmt.Sprintf("%s:%d", fn, *inv.Args[0].U32)]; ok {
			return result(&v)
		}
		return result(nil)
	}
	c.built = append(c.built, fn)
	entry, err := xdr.MarshalBase64(sampleAuthEntry(c.t, c.account, 5, 0, fn))
	require.NoError(c.t, err)
	return &service.SimulateResult{
		Results:         []service.SimResultEntry{{Auth: []string{entry}}},
		TransactionData: minimalSorobanTransactionDataXDR(c.t),
		MinResourceFee:  "100",
		LatestLedger:    testLedger,
	}, nil
}

type countingIndexer struct {
	calls int
	err   error
}

func (f *countingIndexer) IndexAccount(context.Context, string) (int, error) {
	f.calls++
	return 0, f.err
}

type ruleAdminFixture struct {
	svc                                  *RuleAdminService
	chain                                *ruleChain
	indexer                              *countingIndexer
	mock                                 sqlmock.Sqlmock
	account, asset                       string
	sessionPolicy, spendPolicy, thrPolic string
	webauthnVerifier, ed25519Verifier    string
	catalog                              []CatalogAsset
	adminSigner                          AdminSigner
	redis                                *miniredis.Miniredis
}

func newRuleAdminFixture(t *testing.T, mutate ...func(*RuleAdminConfig)) *ruleAdminFixture {
	t.Helper()
	f := &ruleAdminFixture{
		account: testContractAddress(t), asset: testContractAddress(t),
		sessionPolicy: testContractAddress(t), spendPolicy: testContractAddress(t), thrPolic: testContractAddress(t),
		webauthnVerifier: testContractAddress(t), ed25519Verifier: testContractAddress(t),
		indexer:     &countingIndexer{},
		adminSigner: AdminSigner{Type: "passkey", KeyDataHex: adminKeyHex},
	}
	f.catalog = []CatalogAsset{{AssetID: "USDC", ContractID: f.asset, Decimals: 7}}
	f.chain = &ruleChain{t: t, account: f.account, policyReads: map[string]xdr.ScVal{}}
	f.chain.latestLedgerFn = func(context.Context, string) (int64, error) { return testLedger, f.chain.ledgerErr }
	f.chain.sequenceFn = func(context.Context, string, string) (int64, error) { return 100, nil }
	adminKey, err := hex.DecodeString(adminKeyHex)
	require.NoError(t, err)
	f.chain.rules = map[uint32]xdr.ScVal{0: buildTestRuleScVal("default", true, "", externalSignerScVal(t, f.webauthnVerifier, adminKey))}

	registry, err := NewPolicyRegistry(map[PolicyKind]string{
		PolicySession: f.sessionPolicy, PolicySpendingLimit: f.spendPolicy, PolicyThreshold: f.thrPolic,
	})
	require.NoError(t, err)
	kp, err := keypair.Random()
	require.NoError(t, err)
	bundler, err := NewBundlerService(kp.Seed(), "")
	require.NoError(t, err)
	rules := NewContextRulesService(f.chain, "https://rpc.example.com", registry)
	tx := NewTransactionService(f.chain, bundler, rules, "https://rpc.example.com", testPassphrase, f.webauthnVerifier, f.ed25519Verifier, testContractAddress(t), &fakeGasless{}, registry, f.indexer)

	sqlDB, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	f.mock = mock

	cfg := RuleAdminConfig{MinRuleDuration: 10 * time.Minute, MaxRuleDuration: 30 * 24 * time.Hour}
	for _, m := range mutate {
		m(&cfg)
	}
	f.redis = miniredis.RunT(t)
	f.svc = NewRuleAdminService(tx, rules, registry, NewPolicyReader(f.chain, "https://rpc.example.com"), f.indexer, db.New(sqlDB), cfg,
		redis.NewClient(&redis.Options{Addr: f.redis.Addr()}))
	return f
}

// keyRule is a CallContract rule for an ed25519 key carrying one policy.
func (f *ruleAdminFixture) keyRule(t *testing.T, name, target, keyHex, policy string, validUntil *uint32) xdr.ScVal {
	t.Helper()
	key, err := hex.DecodeString(keyHex)
	require.NoError(t, err)
	policyVal, err := scAddress(policy)
	require.NoError(t, err)
	rule := withRuleFields(buildTestRuleScVal(name, false, target, externalSignerScVal(t, f.ed25519Verifier, key)),
		scMapEntry("policies", scVec(policyVal)))
	if validUntil != nil {
		rule = expiresAt(rule, *validUntil)
	}
	return rule
}

func u32p(v uint32) *uint32 { return &v }

func (f *ruleAdminFixture) sessionInput(target string, fns ...string) CreateSessionInput {
	return CreateSessionInput{
		SmartAccountAddress: f.account, Signer: f.adminSigner, TargetContract: target,
		SessionPublicKeyHex: sessionKeyHex, AllowedFns: fns, Duration: time.Hour,
	}
}

func (f *ruleAdminFixture) allowanceInput(limit, period string) CreateAllowanceInput {
	return CreateAllowanceInput{
		SmartAccountAddress: f.account, Signer: f.adminSigner, AssetID: "USDC",
		SpenderPublicKeyHex: sessionKeyHex, Limit: limit, Period: period, Duration: time.Hour,
	}
}

// ── sessions ────────────────────────────────────────────────────────────────

func TestRuleAdmin_CreateSession_Builds(t *testing.T) {
	f := newRuleAdminFixture(t)
	dapp := testContractAddress(t)
	res, err := f.svc.CreateSession(context.Background(), f.sessionInput(dapp, "play", "claim"))
	require.NoError(t, err)
	assert.False(t, res.AlreadyConfigured)
	assert.NotEmpty(t, res.TxXdr)
	assert.Equal(t, uint32(0), res.ContextRuleID, "authorized by the admin rule")
	require.NotNil(t, res.RuleValidUntil)
	assert.Equal(t, uint32(testLedger+3600/ledgerCloseSeconds), *res.RuleValidUntil)
	assert.Equal(t, []string{"add_context_rule"}, f.chain.built)
}

func TestRuleAdmin_CreateSession_ExistingRule(t *testing.T) {
	f := newRuleAdminFixture(t)
	dapp := testContractAddress(t)
	f.chain.rules[3] = f.keyRule(t, "session", dapp, sessionKeyHex, f.sessionPolicy, u32p(5000))
	f.chain.policyReads["get_allowed_fns:3"] = scVec(scSymbol("claim"), scSymbol("play"))

	res, err := f.svc.CreateSession(context.Background(), f.sessionInput(dapp, "play", "claim"))
	require.NoError(t, err)
	assert.True(t, res.AlreadyConfigured)
	assert.Equal(t, uint32(3), res.RuleID)
	assert.Equal(t, uint32(5000), *res.RuleValidUntil)
	assert.Empty(t, f.chain.built)

	_, err = f.svc.CreateSession(context.Background(), f.sessionInput(dapp, "play"))
	require.ErrorIs(t, err, ErrRuleExists)

	// An expired session for the same key is ignored: a new one is built.
	f.chain.rules[3] = f.keyRule(t, "session", dapp, sessionKeyHex, f.sessionPolicy, u32p(10))
	res, err = f.svc.CreateSession(context.Background(), f.sessionInput(dapp, "play"))
	require.NoError(t, err)
	assert.False(t, res.AlreadyConfigured)

	// A failing policy read is an error, not a silent rebuild.
	f.chain.rules[3] = f.keyRule(t, "session", dapp, sessionKeyHex, f.sessionPolicy, nil)
	delete(f.chain.policyReads, "get_allowed_fns:3")
	_, err = f.svc.CreateSession(context.Background(), f.sessionInput(dapp, "play"))
	require.ErrorContains(t, err, "read session 3")
}

func TestRuleAdmin_CreateSession_Guards(t *testing.T) {
	allowed := "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526"
	tests := []struct {
		name    string
		cfg     func(*RuleAdminConfig)
		in      func(f *ruleAdminFixture) CreateSessionInput
		wantErr error
		wantMsg string
	}{
		{"no session policy deployed", nil, func(f *ruleAdminFixture) CreateSessionInput {
			f.svc.registry = &PolicyRegistry{}
			return f.sessionInput(testContractAddress(t), "play")
		}, ErrPolicyNotAvailable, ""},
		{"no functions", nil, func(f *ruleAdminFixture) CreateSessionInput { return f.sessionInput(testContractAddress(t)) }, ErrInvalidRuleParams, ""},
		{"bad session key", nil, func(f *ruleAdminFixture) CreateSessionInput {
			in := f.sessionInput(testContractAddress(t), "play")
			in.SessionPublicKeyHex = "abcd"
			return in
		}, ErrInvalidRuleParams, ""},
		{"no ed25519 verifier", nil, func(f *ruleAdminFixture) CreateSessionInput {
			f.svc.tx.ed25519VerifierAddress = ""
			return f.sessionInput(testContractAddress(t), "play")
		}, ErrPolicyNotAvailable, ""},
		{"target not a contract", nil, func(f *ruleAdminFixture) CreateSessionInput { return f.sessionInput(testGAddress, "play") }, ErrInvalidRuleParams, ""},
		{"target is the account", nil, func(f *ruleAdminFixture) CreateSessionInput { return f.sessionInput(f.account, "play") }, ErrTargetNotAllowed, ""},
		{"target is a policy", nil, func(f *ruleAdminFixture) CreateSessionInput { return f.sessionInput(f.spendPolicy, "play") }, ErrTargetNotAllowed, ""},
		{"target is protected", func(c *RuleAdminConfig) { c.ProtectedContracts = []string{allowed} },
			func(f *ruleAdminFixture) CreateSessionInput { return f.sessionInput(allowed, "play") }, ErrTargetNotAllowed, ""},
		{"target is the fee forwarder", nil, func(f *ruleAdminFixture) CreateSessionInput { return f.sessionInput(testFeeForwarder, "play") }, ErrTargetNotAllowed, ""},
		{"target off the allowlist", func(c *RuleAdminConfig) { c.SessionTargets = []string{allowed} },
			func(f *ruleAdminFixture) CreateSessionInput { return f.sessionInput(testContractAddress(t), "play") }, ErrTargetNotAllowed, ""},
		{"lifetime too short", nil, func(f *ruleAdminFixture) CreateSessionInput {
			in := f.sessionInput(testContractAddress(t), "play")
			in.Duration = time.Minute
			return in
		}, ErrRuleExpiryInvalid, ""},
		{"lifetime too long", nil, func(f *ruleAdminFixture) CreateSessionInput {
			in := f.sessionInput(testContractAddress(t), "play")
			in.Duration = 365 * 24 * time.Hour
			return in
		}, ErrRuleExpiryInvalid, ""},
		{"unknown signer type", nil, func(f *ruleAdminFixture) CreateSessionInput {
			in := f.sessionInput(testContractAddress(t), "play")
			in.Signer = AdminSigner{Type: "rsa"}
			return in
		}, ErrInvalidRuleParams, ""},
		{"caller is not the admin", nil, func(f *ruleAdminFixture) CreateSessionInput {
			in := f.sessionInput(testContractAddress(t), "play")
			in.Signer = AdminSigner{Type: "passkey", KeyDataHex: "ffff"}
			return in
		}, ErrNoUsableAdminRule, ""},
		{"rule read fails", nil, func(f *ruleAdminFixture) CreateSessionInput {
			f.chain.readErr = errors.New("rpc down")
			return f.sessionInput(testContractAddress(t), "play")
		}, nil, "list context rules"},
		{"ledger read fails", nil, func(f *ruleAdminFixture) CreateSessionInput {
			f.chain.ledgerErr = errors.New("rpc down")
			return f.sessionInput(testContractAddress(t), "play")
		}, nil, "get latest ledger"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var mutate []func(*RuleAdminConfig)
			if tc.cfg != nil {
				mutate = append(mutate, tc.cfg)
			}
			f := newRuleAdminFixture(t, mutate...)
			_, err := f.svc.CreateSession(context.Background(), tc.in(f))
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			} else {
				require.ErrorContains(t, err, tc.wantMsg)
			}
			assert.Empty(t, f.chain.built)
		})
	}
}

func TestRuleAdmin_AdminRuleSelection(t *testing.T) {
	adminKey, err := hex.DecodeString(adminKeyHex)
	require.NoError(t, err)
	tests := []struct {
		name string
		rule func(f *ruleAdminFixture) xdr.ScVal
		ok   bool
	}{
		{"sole signer", func(f *ruleAdminFixture) xdr.ScVal {
			return buildTestRuleScVal("default", true, "", externalSignerScVal(t, f.webauthnVerifier, adminKey))
		}, true},
		{"shares the rule with another signer", func(f *ruleAdminFixture) xdr.ScVal {
			return buildTestRuleScVal("default", true, "", externalSignerScVal(t, f.webauthnVerifier, adminKey), delegatedSignerScVal(t, testGAddress))
		}, false},
		{"rule has a policy", func(f *ruleAdminFixture) xdr.ScVal {
			p, _ := scAddress(f.thrPolic)
			return withRuleFields(buildTestRuleScVal("default", true, "", externalSignerScVal(t, f.webauthnVerifier, adminKey)), scMapEntry("policies", scVec(p)))
		}, false},
		{"rule about to expire", func(f *ruleAdminFixture) xdr.ScVal {
			return expiresAt(buildTestRuleScVal("default", true, "", externalSignerScVal(t, f.webauthnVerifier, adminKey)), testLedger+1)
		}, false},
		{"not a Default rule", func(f *ruleAdminFixture) xdr.ScVal {
			return buildTestRuleScVal("send", false, testContractAddress(t), externalSignerScVal(t, f.webauthnVerifier, adminKey))
		}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newRuleAdminFixture(t)
			f.chain.rules[0] = tc.rule(f)
			_, err := f.svc.loadAdmin(context.Background(), f.account, f.adminSigner)
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrNoUsableAdminRule)
			}
		})
	}

	t.Run("ed25519 and delegated admins", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		ed, err := hex.DecodeString(sessionKeyHex)
		require.NoError(t, err)
		f.chain.rules[0] = buildTestRuleScVal("default", true, "", externalSignerScVal(t, f.ed25519Verifier, ed))
		_, err = f.svc.loadAdmin(context.Background(), f.account, AdminSigner{Type: "ed25519", PublicKeyHex: sessionKeyHex})
		require.NoError(t, err)

		f.chain.rules[0] = buildTestRuleScVal("default", true, "", delegatedSignerScVal(t, testGAddress))
		_, err = f.svc.loadAdmin(context.Background(), f.account, AdminSigner{Type: "delegated", GAddress: testGAddress})
		require.NoError(t, err)

		for _, bad := range []AdminSigner{{Type: "passkey"}, {Type: "ed25519"}, {Type: "delegated", GAddress: "nope"}} {
			_, err = f.svc.loadAdmin(context.Background(), f.account, bad)
			require.ErrorIs(t, err, ErrInvalidRuleParams, bad.Type)
		}
	})
}

// ── allowances ──────────────────────────────────────────────────────────────

func TestRuleAdmin_CreateAllowance(t *testing.T) {
	ctx := context.Background()

	t.Run("builds", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		res, err := f.svc.CreateAllowance(ctx, f.allowanceInput("50", "week"), f.catalog)
		require.NoError(t, err)
		assert.NotEmpty(t, res.TxXdr)
		assert.Equal(t, []string{"add_context_rule"}, f.chain.built)
	})

	t.Run("existing allowance", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		f.chain.rules[2] = f.keyRule(t, "allowance", f.asset, sessionKeyHex, f.spendPolicy, nil)
		f.chain.policyReads["get_spending_limit_data:2"] = spendingDataScVal(500_000_000, 0, allowancePeriodLedgers["week"])

		res, err := f.svc.CreateAllowance(ctx, f.allowanceInput("50", "week"), f.catalog)
		require.NoError(t, err)
		assert.True(t, res.AlreadyConfigured)
		assert.Equal(t, uint32(2), res.RuleID)

		_, err = f.svc.CreateAllowance(ctx, f.allowanceInput("50", "day"), f.catalog)
		require.ErrorIs(t, err, ErrRuleExists)

		delete(f.chain.policyReads, "get_spending_limit_data:2")
		_, err = f.svc.CreateAllowance(ctx, f.allowanceInput("50", "week"), f.catalog)
		require.ErrorContains(t, err, "read allowance 2")
	})

	tests := []struct {
		name    string
		in      func(f *ruleAdminFixture) CreateAllowanceInput
		wantErr error
	}{
		{"no spending-limit policy", func(f *ruleAdminFixture) CreateAllowanceInput {
			f.svc.registry = &PolicyRegistry{}
			return f.allowanceInput("1", "day")
		}, ErrPolicyNotAvailable},
		{"unknown asset", func(f *ruleAdminFixture) CreateAllowanceInput {
			in := f.allowanceInput("1", "day")
			in.AssetID = "DOGE"
			return in
		}, ErrInvalidRuleParams},
		{"bad period", func(f *ruleAdminFixture) CreateAllowanceInput { return f.allowanceInput("1", "year") }, ErrInvalidRuleParams},
		{"zero limit", func(f *ruleAdminFixture) CreateAllowanceInput { return f.allowanceInput("0", "day") }, ErrInvalidRuleParams},
		{"bad limit", func(f *ruleAdminFixture) CreateAllowanceInput { return f.allowanceInput("lots", "day") }, ErrInvalidRuleParams},
		{"bad spender key", func(f *ruleAdminFixture) CreateAllowanceInput {
			in := f.allowanceInput("1", "day")
			in.SpenderPublicKeyHex = "zz"
			return in
		}, ErrInvalidRuleParams},
		{"asset is the account", func(f *ruleAdminFixture) CreateAllowanceInput {
			f.catalog[0].ContractID = f.account
			return f.allowanceInput("1", "day")
		}, ErrTargetNotAllowed},
		{"not the admin", func(f *ruleAdminFixture) CreateAllowanceInput {
			in := f.allowanceInput("1", "day")
			in.Signer = AdminSigner{Type: "passkey", KeyDataHex: "ffff"}
			return in
		}, ErrNoUsableAdminRule},
		{"bad lifetime", func(f *ruleAdminFixture) CreateAllowanceInput {
			in := f.allowanceInput("1", "day")
			in.Duration = time.Second
			return in
		}, ErrRuleExpiryInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newRuleAdminFixture(t)
			_, err := f.svc.CreateAllowance(ctx, tc.in(f), f.catalog)
			require.ErrorIs(t, err, tc.wantErr)
			assert.Empty(t, f.chain.built)
		})
	}
}

func TestRuleAdmin_UpdateAllowanceLimit(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) *ruleAdminFixture {
		f := newRuleAdminFixture(t)
		f.chain.rules[2] = f.keyRule(t, "allowance", f.asset, sessionKeyHex, f.spendPolicy, u32p(9000))
		f.chain.rules[3] = f.keyRule(t, "session", testContractAddress(t), sessionKeyHex, f.sessionPolicy, nil)
		f.chain.policyReads["get_spending_limit_data:2"] = spendingDataScVal(500_000_000, 0, 120960)
		return f
	}
	in := func(f *ruleAdminFixture, id uint32, limit string) UpdateAllowanceInput {
		return UpdateAllowanceInput{SmartAccountAddress: f.account, Signer: f.adminSigner, RuleID: id, Limit: limit}
	}

	t.Run("builds set_spending_limit", func(t *testing.T) {
		f := setup(t)
		res, err := f.svc.UpdateAllowanceLimit(ctx, in(f, 2, "75"), f.catalog)
		require.NoError(t, err)
		assert.Equal(t, uint32(2), res.RuleID)
		assert.Equal(t, uint32(9000), *res.RuleValidUntil)
		assert.Equal(t, []string{"set_spending_limit"}, f.chain.built)
	})
	t.Run("same limit is already configured", func(t *testing.T) {
		f := setup(t)
		res, err := f.svc.UpdateAllowanceLimit(ctx, in(f, 2, "50"), f.catalog)
		require.NoError(t, err)
		assert.True(t, res.AlreadyConfigured)
		assert.Empty(t, f.chain.built)
	})

	tests := []struct {
		name    string
		run     func(f *ruleAdminFixture) error
		wantErr error
		wantMsg string
	}{
		{"unknown rule", func(f *ruleAdminFixture) error {
			_, err := f.svc.UpdateAllowanceLimit(ctx, in(f, 9, "1"), f.catalog)
			return err
		}, ErrContextRuleNotFound, ""},
		{"a session is not an allowance", func(f *ruleAdminFixture) error {
			_, err := f.svc.UpdateAllowanceLimit(ctx, in(f, 3, "1"), f.catalog)
			return err
		}, ErrRuleNotManageable, ""},
		{"the admin rule", func(f *ruleAdminFixture) error {
			_, err := f.svc.UpdateAllowanceLimit(ctx, in(f, 0, "1"), f.catalog)
			return err
		}, ErrRuleNotManageable, ""},
		{"token left the catalog", func(f *ruleAdminFixture) error {
			_, err := f.svc.UpdateAllowanceLimit(ctx, in(f, 2, "1"), nil)
			return err
		}, ErrRuleNotManageable, ""},
		{"bad limit", func(f *ruleAdminFixture) error {
			_, err := f.svc.UpdateAllowanceLimit(ctx, in(f, 2, "-1"), f.catalog)
			return err
		}, ErrInvalidRuleParams, ""},
		{"no policy deployed", func(f *ruleAdminFixture) error {
			f.svc.registry = &PolicyRegistry{}
			_, err := f.svc.UpdateAllowanceLimit(ctx, in(f, 2, "1"), f.catalog)
			return err
		}, ErrPolicyNotAvailable, ""},
		{"not the admin", func(f *ruleAdminFixture) error {
			i := in(f, 2, "1")
			i.Signer.KeyDataHex = "ffff"
			_, err := f.svc.UpdateAllowanceLimit(ctx, i, f.catalog)
			return err
		}, ErrNoUsableAdminRule, ""},
		{"policy read fails", func(f *ruleAdminFixture) error {
			delete(f.chain.policyReads, "get_spending_limit_data:2")
			_, err := f.svc.UpdateAllowanceLimit(ctx, in(f, 2, "1"), f.catalog)
			return err
		}, nil, "read allowance 2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			err := tc.run(f)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			} else {
				require.ErrorContains(t, err, tc.wantMsg)
			}
			assert.Empty(t, f.chain.built)
		})
	}
}

// ── revoke / extend ─────────────────────────────────────────────────────────

func TestRuleAdmin_RevokeAndExtend(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) *ruleAdminFixture {
		f := newRuleAdminFixture(t)
		f.chain.rules[2] = f.keyRule(t, "allowance", f.asset, sessionKeyHex, f.spendPolicy, nil)
		f.chain.rules[3] = f.keyRule(t, "session", testContractAddress(t), sessionKeyHex, f.sessionPolicy, nil)
		return f
	}
	change := func(f *ruleAdminFixture, id uint32, kind RuleKind) RuleChangeInput {
		return RuleChangeInput{SmartAccountAddress: f.account, Signer: f.adminSigner, RuleID: id, Kind: kind, Duration: 2 * time.Hour}
	}

	t.Run("revoke builds remove_context_rule", func(t *testing.T) {
		for _, c := range []struct {
			id   uint32
			kind RuleKind
		}{{3, RuleKindSession}, {2, RuleKindAllowance}} {
			f := setup(t)
			res, err := f.svc.RevokeRule(ctx, change(f, c.id, c.kind))
			require.NoError(t, err)
			assert.Equal(t, c.id, res.RuleID)
			assert.Equal(t, []string{"remove_context_rule"}, f.chain.built)
		}
	})
	t.Run("extend builds update_context_rule_valid_until", func(t *testing.T) {
		f := setup(t)
		res, err := f.svc.ExtendRule(ctx, change(f, 3, RuleKindSession))
		require.NoError(t, err)
		assert.Equal(t, uint32(testLedger+7200/ledgerCloseSeconds), *res.RuleValidUntil)
		assert.Equal(t, []string{"update_context_rule_valid_until"}, f.chain.built)
	})

	refusals := []struct {
		name    string
		id      uint32
		kind    RuleKind
		mutate  func(*RuleChangeInput)
		wantErr error
	}{
		{"admin rule", 0, RuleKindSession, nil, ErrRuleNotManageable},
		{"allowance through the session route", 2, RuleKindSession, nil, ErrRuleNotManageable},
		{"session through the allowance route", 3, RuleKindAllowance, nil, ErrRuleNotManageable},
		{"missing rule", 7, RuleKindSession, nil, ErrContextRuleNotFound},
		{"not the admin", 3, RuleKindSession, func(in *RuleChangeInput) { in.Signer.KeyDataHex = "ffff" }, ErrNoUsableAdminRule},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			in := change(f, tc.id, tc.kind)
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			_, err := f.svc.RevokeRule(ctx, in)
			require.ErrorIs(t, err, tc.wantErr)
			_, err = f.svc.ExtendRule(ctx, in)
			require.ErrorIs(t, err, tc.wantErr)
			assert.Empty(t, f.chain.built)
		})
	}
	t.Run("extend lifetime out of range", func(t *testing.T) {
		f := setup(t)
		in := change(f, 3, RuleKindSession)
		in.Duration = time.Second
		_, err := f.svc.ExtendRule(ctx, in)
		require.ErrorIs(t, err, ErrRuleExpiryInvalid)
	})
}

func TestRuleAdmin_ValidUntilOverflow(t *testing.T) {
	f := newRuleAdminFixture(t, func(c *RuleAdminConfig) { c.MaxRuleDuration = 1 << 62 })
	_, err := f.svc.validUntilFor(^uint32(0)-1, time.Hour)
	require.ErrorIs(t, err, ErrRuleExpiryInvalid)
}

// ── confirm ─────────────────────────────────────────────────────────────────

func returnMetaXDR(t *testing.T, ret xdr.ScVal) string {
	t.Helper()
	b64, err := xdr.MarshalBase64(xdr.TransactionMeta{V: 3, V3: &xdr.TransactionMetaV3{SorobanMeta: &xdr.SorobanTransactionMeta{ReturnValue: ret}}})
	require.NoError(t, err)
	return b64
}

func TestRuleAdmin_ConfirmRuleChange(t *testing.T) {
	ctx := context.Background()
	confirm := func(t *testing.T, f *ruleAdminFixture, status, env, meta string) (ConfirmRuleResult, error) {
		t.Helper()
		f.chain.getTxFn = func(context.Context, string, string) (*service.GetTxResult, error) {
			return &service.GetTxResult{Status: status, EnvelopeXdr: env, ResultMetaXdr: meta}, nil
		}
		return f.svc.ConfirmRuleChange(ctx, f.account, "abc")
	}
	ruleMap := func(id uint32) xdr.ScVal { return scMap(scMapEntry("id", scU32(id))) }

	t.Run("account calls", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		accountID, err := contractIDFromAddress(f.account)
		require.NoError(t, err)

		res, err := confirm(t, f, service.RPCStatusSuccess, testInvocationEnvelope(t, accountID, "add_context_rule", scU32(0)), returnMetaXDR(t, ruleMap(7)))
		require.NoError(t, err)
		assert.Equal(t, ConfirmRuleResult{Function: "add_context_rule", RuleID: 7}, res)

		res, err = confirm(t, f, service.RPCStatusSuccess, testInvocationEnvelope(t, accountID, "remove_context_rule", scU32(4)), "")
		require.NoError(t, err)
		assert.Equal(t, ConfirmRuleResult{Function: "remove_context_rule", RuleID: 4}, res)
		assert.Equal(t, 2, f.indexer.calls)

		_, err = confirm(t, f, service.RPCStatusSuccess, testInvocationEnvelope(t, accountID, "add_context_rule"), returnMetaXDR(t, scU32(1)))
		require.ErrorContains(t, err, "extract new rule id")
		_, err = confirm(t, f, service.RPCStatusSuccess, testInvocationEnvelope(t, accountID, "upgrade", scU32(1)), "")
		require.ErrorIs(t, err, ErrChainCallMismatch)
		_, err = confirm(t, f, service.RPCStatusSuccess, testInvocationEnvelope(t, accountID, "remove_context_rule", scString("4")), "")
		require.ErrorIs(t, err, ErrChainCallMismatch)
	})

	t.Run("policy setters", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		accountVal, err := scAddress(f.account)
		require.NoError(t, err)
		otherVal, err := scAddress(testContractAddress(t))
		require.NoError(t, err)
		spendID, err := contractIDFromAddress(f.spendPolicy)
		require.NoError(t, err)
		thrID, err := contractIDFromAddress(f.thrPolic)
		require.NoError(t, err)
		sessionID, err := contractIDFromAddress(f.sessionPolicy)
		require.NoError(t, err)

		res, err := confirm(t, f, service.RPCStatusSuccess, testInvocationEnvelope(t, spendID, "set_spending_limit", scI128(0, 5), ruleMap(2), accountVal), "")
		require.NoError(t, err)
		assert.Equal(t, ConfirmRuleResult{Function: "set_spending_limit", RuleID: 2}, res)
		res, err = confirm(t, f, service.RPCStatusSuccess, testInvocationEnvelope(t, thrID, "set_threshold", scU32(2), ruleMap(0), accountVal), "")
		require.NoError(t, err)
		assert.Equal(t, uint32(0), res.RuleID)

		mismatches := map[string]string{
			"another account": testInvocationEnvelope(t, spendID, "set_spending_limit", scI128(0, 5), ruleMap(2), otherVal),
			"wrong function":  testInvocationEnvelope(t, spendID, "set_threshold", scU32(2), ruleMap(2), accountVal),
			"no setter":       testInvocationEnvelope(t, sessionID, "set_allowed_fns", scVec(), ruleMap(2), accountVal),
			"missing rule id": testInvocationEnvelope(t, spendID, "set_spending_limit", scI128(0, 5), scMap(), accountVal),
			"wrong arity":     testInvocationEnvelope(t, spendID, "set_spending_limit", scI128(0, 5)),
		}
		for name, env := range mismatches {
			_, err := confirm(t, f, service.RPCStatusSuccess, env, "")
			require.ErrorIs(t, err, ErrChainCallMismatch, name)
		}
	})

	t.Run("failures", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		accountID, err := contractIDFromAddress(f.account)
		require.NoError(t, err)
		env := testInvocationEnvelope(t, accountID, "remove_context_rule", scU32(4))

		_, err = confirm(t, f, service.RPCStatusFailed, env, "")
		require.ErrorIs(t, err, ErrChainCallNotSuccessful)

		f.indexer.err = errors.New("db down")
		res, err := confirm(t, f, service.RPCStatusSuccess, env, "")
		require.ErrorIs(t, err, ErrRuleIndexFailed)
		assert.Equal(t, uint32(4), res.RuleID, "the change is still reported")

		_, err = f.svc.classifyAdminInvocation(decodedInvocation{}, "nope", "")
		require.ErrorIs(t, err, ErrInvalidRuleParams)
	})
}

// ── list ────────────────────────────────────────────────────────────────────

var sqlListActiveRules = regexp.QuoteMeta("FROM webapp.context_rules\nWHERE smart_account_address = $1 AND status = 'active'")

func ruleRows(rows ...[]driver.Value) *sqlmock.Rows {
	r := sqlmock.NewRows([]string{"id", "smart_account_address", "rule_id", "purpose", "scope_kind", "scope_target", "name",
		"valid_until_ledger", "signers", "policies", "status", "created_tx_hash", "removed_tx_hash", "created_at", "updated_at"})
	for _, row := range rows {
		r.AddRow(row...)
	}
	return r
}

func ruleRow(account string, id int64, purpose, scope string, target any, validUntil any, signers, policies string) []driver.Value {
	return []driver.Value{"6f1c1d2e-1111-4222-8333-444455556666", account, id, purpose, scope, target, purpose, validUntil,
		[]byte(signers), []byte(policies), "active", nil, nil, time.Now(), time.Now()}
}

func TestRuleAdmin_ListRules(t *testing.T) {
	ctx := context.Background()

	t.Run("reads policy settings live", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		pol := func(kind PolicyKind, addr string) string {
			b, err := json.Marshal([]indexedPolicy{{Kind: kind, Address: addr}})
			require.NoError(t, err)
			return string(b)
		}
		f.mock.ExpectQuery(sqlListActiveRules).WithArgs(f.account).WillReturnRows(ruleRows(
			ruleRow(f.account, 0, RulePurposeAdmin, "default", nil, nil, `[{"kind":"External","key_data_hex":"aabbccdd"}]`, pol(PolicyThreshold, f.thrPolic)),
			ruleRow(f.account, 2, "allowance", "call_contract", f.asset, int64(testLedger+100), `[]`, pol(PolicySpendingLimit, f.spendPolicy)),
			ruleRow(f.account, 3, "session", "call_contract", f.asset, int64(testLedger-1), `[]`, pol(PolicySession, f.sessionPolicy)),
			ruleRow(f.account, 4, "unknown", "default", nil, nil, `[]`, pol(PolicyUnknown, testContractAddress(t))),
		))
		f.chain.policyReads["get_threshold:0"] = scU32(1)
		f.chain.policyReads["get_spending_limit_data:2"] = spendingDataScVal(100, 30, 50, [2]int64{30, testLedger - 10})
		f.chain.policyReads["get_allowed_fns:3"] = scVec(scSymbol("play"))

		views, err := f.svc.ListRules(ctx, f.account)
		require.NoError(t, err)
		require.Len(t, views, 4)
		assert.Equal(t, uint32(1), *views[0].Policies[0].Threshold)
		assert.Nil(t, views[0].ValidUntil)
		assert.Equal(t, "aabbccdd", views[0].Signers[0].KeyDataHex)

		sl := views[1].Policies[0].SpendingLimit
		require.NotNil(t, sl)
		assert.Equal(t, SpendingLimitView{Limit: "100", PeriodLedgers: 50, SpentInWindow: "30"}, *sl)
		assert.False(t, views[1].Expired)
		assert.WithinDuration(t, time.Now().Add(500*time.Second), *views[1].ExpiresAtEstimate, 5*time.Second)

		assert.Equal(t, []string{"play"}, views[2].Policies[0].AllowedFns)
		assert.True(t, views[2].Expired)
		assert.Nil(t, views[3].Policies[0].Threshold)
		require.NoError(t, f.mock.ExpectationsWereMet())
	})

	t.Run("a failed policy read still lists the rule", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		f.mock.ExpectQuery(sqlListActiveRules).WillReturnRows(ruleRows(
			ruleRow(f.account, 2, "allowance", "call_contract", f.asset, nil, `[]`, `[{"kind":"spending_limit","address":"`+f.spendPolicy+`"}]`),
		))
		views, err := f.svc.ListRules(ctx, f.account)
		require.NoError(t, err)
		assert.Nil(t, views[0].Policies[0].SpendingLimit)
	})

	t.Run("indexes a known account it has never indexed", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		f.mock.ExpectQuery(sqlListActiveRules).WillReturnRows(ruleRows())
		expectKnown(f, true)
		f.mock.ExpectQuery(sqlListActiveRules).WillReturnRows(ruleRows(ruleRow(f.account, 0, RulePurposeAdmin, "default", nil, nil, `[]`, `[]`)))
		views, err := f.svc.ListRules(ctx, f.account)
		require.NoError(t, err)
		assert.Len(t, views, 1)
		assert.Equal(t, 1, f.indexer.calls)
	})

	t.Run("never indexes an account latch-api doesn't serve", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		f.mock.ExpectQuery(sqlListActiveRules).WillReturnRows(ruleRows())
		expectKnown(f, false)
		_, err := f.svc.ListRules(ctx, f.account)
		require.ErrorIs(t, err, ErrUnknownAccount)
		assert.Zero(t, f.indexer.calls)
	})

	errs := []struct {
		name   string
		expect func(f *ruleAdminFixture)
		want   string
	}{
		{"known-account check fails", func(f *ruleAdminFixture) {
			f.mock.ExpectQuery(sqlListActiveRules).WillReturnRows(ruleRows())
			f.mock.ExpectQuery(sqlIsKnownAccount).WillReturnError(errors.New("db down"))
		}, "check known account"},
		{"query fails", func(f *ruleAdminFixture) {
			f.mock.ExpectQuery(sqlListActiveRules).WillReturnError(errors.New("db down"))
		}, "list indexed rules"},
		{"index fails", func(f *ruleAdminFixture) {
			f.mock.ExpectQuery(sqlListActiveRules).WillReturnRows(ruleRows())
			expectKnown(f, true)
			f.indexer.err = errors.New("rpc down")
		}, "index account"},
		{"re-read fails", func(f *ruleAdminFixture) {
			f.mock.ExpectQuery(sqlListActiveRules).WillReturnRows(ruleRows())
			expectKnown(f, true)
			f.mock.ExpectQuery(sqlListActiveRules).WillReturnError(errors.New("db down"))
		}, "list indexed rules"},
		{"ledger read fails", func(f *ruleAdminFixture) {
			f.mock.ExpectQuery(sqlListActiveRules).WillReturnRows(ruleRows(ruleRow(f.account, 0, "admin", "default", nil, nil, `[]`, `[]`)))
			f.chain.ledgerErr = errors.New("rpc down")
		}, "get latest ledger"},
		{"bad signers json", func(f *ruleAdminFixture) {
			f.mock.ExpectQuery(sqlListActiveRules).WillReturnRows(ruleRows(ruleRow(f.account, 0, "admin", "default", nil, nil, `{`, `[]`)))
		}, "decode signers"},
		{"bad policies json", func(f *ruleAdminFixture) {
			f.mock.ExpectQuery(sqlListActiveRules).WillReturnRows(ruleRows(ruleRow(f.account, 0, "admin", "default", nil, nil, `[]`, `{`)))
		}, "decode policies"},
	}
	for _, tc := range errs {
		t.Run(tc.name, func(t *testing.T) {
			f := newRuleAdminFixture(t)
			tc.expect(f)
			_, err := f.svc.ListRules(ctx, f.account)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func expectKnown(f *ruleAdminFixture, known bool) {
	f.mock.ExpectQuery(sqlIsKnownAccount).WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(known))
}

func TestRuleAdmin_RequireOwner(t *testing.T) {
	ctx := context.Background()
	owner := uuid.New()
	sqlRegistration := `name: GetSmartAccountRegistrationUserID`
	tests := []struct {
		name    string
		userID  func(f *ruleAdminFixture) string
		scope   string
		expect  func(f *ruleAdminFixture)
		wantErr error
		wantMsg string
	}{
		{"registered owner", func(*ruleAdminFixture) string { return owner.String() }, "", func(f *ruleAdminFixture) {
			f.mock.ExpectQuery(sqlRegistration).WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(owner))
		}, nil, ""},
		{"another user", func(*ruleAdminFixture) string { return uuid.NewString() }, "", func(f *ruleAdminFixture) {
			f.mock.ExpectQuery(sqlRegistration).WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(owner))
		}, ErrNotAccountOwner, ""},
		{"not registered", func(*ruleAdminFixture) string { return owner.String() }, "", func(f *ruleAdminFixture) {
			f.mock.ExpectQuery(sqlRegistration).WillReturnError(sql.ErrNoRows)
		}, ErrNotAccountOwner, ""},
		{"registration read fails", func(*ruleAdminFixture) string { return owner.String() }, "", func(f *ruleAdminFixture) {
			f.mock.ExpectQuery(sqlRegistration).WillReturnError(errors.New("db down"))
		}, nil, "get smart account registration"},
		{"user id is not a uuid", func(*ruleAdminFixture) string { return "nope" }, "", func(*ruleAdminFixture) {}, ErrNotAccountOwner, ""},
		{"wallet token for this wallet", func(f *ruleAdminFixture) string { return f.account }, service.ScopeWallet, func(*ruleAdminFixture) {}, nil, ""},
		{"wallet token for another wallet", func(*ruleAdminFixture) string { return testContractAddress(t) }, service.ScopeWallet, func(*ruleAdminFixture) {}, ErrNotAccountOwner, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newRuleAdminFixture(t)
			tc.expect(f)
			err := f.svc.RequireOwner(ctx, tc.userID(f), tc.scope, f.account)
			switch {
			case tc.wantErr != nil:
				require.ErrorIs(t, err, tc.wantErr)
			case tc.wantMsg != "":
				require.ErrorContains(t, err, tc.wantMsg)
			default:
				require.NoError(t, err)
			}
			require.NoError(t, f.mock.ExpectationsWereMet())
		})
	}
}

func TestRuleAdmin_RequireKnownAccount(t *testing.T) {
	f := newRuleAdminFixture(t)
	expectKnown(f, true)
	require.NoError(t, f.svc.RequireKnownAccount(context.Background(), f.account))
	expectKnown(f, false)
	require.ErrorIs(t, f.svc.RequireKnownAccount(context.Background(), f.account), ErrUnknownAccount)
}

// ── F11: duplicate builds and expiry ────────────────────────────────────────

var sqlGetRuleByID = regexp.QuoteMeta("FROM webapp.context_rules\nWHERE smart_account_address = $1 AND rule_id = $2")

func TestRuleAdmin_RuleIntents(t *testing.T) {
	ctx := context.Background()

	t.Run("a retry while the first build may be landing is refused", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		dapp := testContractAddress(t)
		first, err := f.svc.CreateSession(ctx, f.sessionInput(dapp, "play"))
		require.NoError(t, err)
		key := ruleIntentKey(f.account, RulePurposeSession, dapp, sessionKeyHex)
		got, err := f.redis.Get(key)
		require.NoError(t, err)
		assert.Equal(t, first.AuthDigestHex, got, "the intent holds the build's auth digest")
		assert.Equal(t, ruleIntentTTL, f.redis.TTL(key))

		_, err = f.svc.CreateSession(ctx, f.sessionInput(dapp, "play"))
		require.ErrorIs(t, err, ErrRuleChangePending)

		// A different key or target is a different rule.
		_, err = f.svc.CreateSession(ctx, f.sessionInput(testContractAddress(t), "play"))
		require.NoError(t, err)

		// Allowances are guarded the same way.
		_, err = f.svc.CreateAllowance(ctx, f.allowanceInput("10", "day"), f.catalog)
		require.NoError(t, err)
		_, err = f.svc.CreateAllowance(ctx, f.allowanceInput("10", "day"), f.catalog)
		require.ErrorIs(t, err, ErrRuleChangePending)
	})

	t.Run("after confirm the retry answers alreadyConfigured", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		dapp := testContractAddress(t)
		_, err := f.svc.CreateSession(ctx, f.sessionInput(dapp, "play"))
		require.NoError(t, err)

		// The rule lands as id 3 and is confirmed.
		accountID, err := contractIDFromAddress(f.account)
		require.NoError(t, err)
		f.chain.getTxFn = func(context.Context, string, string) (*service.GetTxResult, error) {
			return &service.GetTxResult{Status: service.RPCStatusSuccess,
				EnvelopeXdr:   testInvocationEnvelope(t, accountID, "add_context_rule", scU32(0)),
				ResultMetaXdr: returnMetaXDR(t, scMap(scMapEntry("id", scU32(3))))}, nil
		}
		f.mock.ExpectQuery(sqlGetRuleByID).WithArgs(f.account, int64(3)).WillReturnRows(ruleRows(
			ruleRow(f.account, 3, RulePurposeSession, "call_contract", dapp, int64(5000),
				`[{"kind":"External","key_data_hex":"`+sessionKeyHex+`"}]`, `[]`)))
		res, err := f.svc.ConfirmRuleChange(ctx, f.account, "abc")
		require.NoError(t, err)
		assert.Equal(t, RulePurposeSession, res.Purpose)
		assert.False(t, f.redis.Exists(ruleIntentKey(f.account, RulePurposeSession, dapp, sessionKeyHex)), "confirm clears the intent")

		f.chain.rules[3] = f.keyRule(t, "session", dapp, sessionKeyHex, f.sessionPolicy, u32p(uint32(testLedger+3600/ledgerCloseSeconds)))
		f.chain.policyReads["get_allowed_fns:3"] = scVec(scSymbol("play"))
		again, err := f.svc.CreateSession(ctx, f.sessionInput(dapp, "play"))
		require.NoError(t, err)
		assert.True(t, again.AlreadyConfigured)
		assert.False(t, again.ExpiryDiffers, "the same lifetime")
		require.NoError(t, f.mock.ExpectationsWereMet())
	})

	t.Run("Redis down: the build is allowed", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		f.redis.Close()
		_, err := f.svc.CreateSession(ctx, f.sessionInput(testContractAddress(t), "play"))
		require.NoError(t, err)
	})

	t.Run("no intent store", func(t *testing.T) {
		f := newRuleAdminFixture(t)
		f.svc.intents = nil
		dapp := testContractAddress(t)
		for range 2 {
			_, err := f.svc.CreateSession(ctx, f.sessionInput(dapp, "play"))
			require.NoError(t, err)
		}
		f.svc.releaseIntent(ctx, "k")
	})
}

func TestRuleAdmin_ExpiryDiffers(t *testing.T) {
	f := newRuleAdminFixture(t)
	dapp := testContractAddress(t)
	f.chain.policyReads["get_allowed_fns:3"] = scVec(scSymbol("play"))
	hour := uint32(3600 / ledgerCloseSeconds)

	tests := []struct {
		name     string
		existing *uint32
		duration time.Duration
		want     bool
	}{
		{"same lifetime", u32p(uint32(testLedger) + hour), time.Hour, false},
		{"within an hour", u32p(uint32(testLedger) + hour), 90 * time.Minute, false},
		{"a day longer", u32p(uint32(testLedger) + hour), 25 * time.Hour, true},
		{"existing has no expiry", nil, time.Hour, true},
		{"requested lifetime out of bounds: not flagged", u32p(uint32(testLedger) + hour), time.Second, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f.chain.rules[3] = f.keyRule(t, "session", dapp, sessionKeyHex, f.sessionPolicy, tc.existing)
			in := f.sessionInput(dapp, "play")
			in.Duration = tc.duration
			res, err := f.svc.CreateSession(context.Background(), in)
			require.NoError(t, err)
			require.True(t, res.AlreadyConfigured)
			assert.Equal(t, tc.want, res.ExpiryDiffers)
		})
	}

	t.Run("allowance", func(t *testing.T) {
		f.chain.rules[4] = f.keyRule(t, "allowance", f.asset, sessionKeyHex, f.spendPolicy, u32p(uint32(testLedger)+hour))
		f.chain.policyReads["get_spending_limit_data:4"] = spendingDataScVal(100_000_000, 0, allowancePeriodLedgers["day"])
		in := f.allowanceInput("10", "day")
		in.Duration = 48 * time.Hour
		res, err := f.svc.CreateAllowance(context.Background(), in, f.catalog)
		require.NoError(t, err)
		require.True(t, res.AlreadyConfigured)
		assert.True(t, res.ExpiryDiffers)
	})
}

// F17: confirm records the transaction that created or removed a rule.
func TestRuleAdmin_ConfirmRecordsTx(t *testing.T) {
	ctx := context.Background()
	f := newRuleAdminFixture(t)
	accountID, err := contractIDFromAddress(f.account)
	require.NoError(t, err)
	sqlCreatedTx := regexp.QuoteMeta("SET created_tx_hash = $3")
	sqlRemovedTx := regexp.QuoteMeta("SET removed_tx_hash = $3")

	f.chain.getTxFn = func(context.Context, string, string) (*service.GetTxResult, error) {
		return &service.GetTxResult{Status: service.RPCStatusSuccess,
			EnvelopeXdr:   testInvocationEnvelope(t, accountID, "add_context_rule", scU32(0)),
			ResultMetaXdr: returnMetaXDR(t, scMap(scMapEntry("id", scU32(7))))}, nil
	}
	f.mock.ExpectExec(sqlCreatedTx).WithArgs(f.account, int64(7), "tx-add").WillReturnResult(sqlmock.NewResult(0, 1))
	f.mock.ExpectQuery(sqlGetRuleByID).WillReturnError(sql.ErrNoRows)
	_, err = f.svc.ConfirmRuleChange(ctx, f.account, "tx-add")
	require.NoError(t, err)

	f.chain.getTxFn = func(context.Context, string, string) (*service.GetTxResult, error) {
		return &service.GetTxResult{Status: service.RPCStatusSuccess, EnvelopeXdr: testInvocationEnvelope(t, accountID, "remove_context_rule", scU32(7))}, nil
	}
	f.mock.ExpectExec(sqlRemovedTx).WithArgs(f.account, int64(7), "tx-rm").WillReturnError(errors.New("db down"))
	f.mock.ExpectQuery(sqlGetRuleByID).WillReturnError(sql.ErrNoRows)
	_, err = f.svc.ConfirmRuleChange(ctx, f.account, "tx-rm")
	require.NoError(t, err, "a failed history write doesn't fail confirm")
	require.NoError(t, f.mock.ExpectationsWereMet())
}

func TestRuleAdmin_ConfirmPurpose(t *testing.T) {
	ctx := context.Background()
	f := newRuleAdminFixture(t)
	accountID, err := contractIDFromAddress(f.account)
	require.NoError(t, err)
	f.chain.getTxFn = func(context.Context, string, string) (*service.GetTxResult, error) {
		return &service.GetTxResult{Status: service.RPCStatusSuccess, EnvelopeXdr: testInvocationEnvelope(t, accountID, "remove_context_rule", scU32(4))}, nil
	}

	f.mock.ExpectQuery(sqlGetRuleByID).WithArgs(f.account, int64(4)).WillReturnRows(ruleRows(
		ruleRow(f.account, 4, RulePurposeAllowance, "call_contract", f.asset, nil, `[]`, `[]`)))
	res, err := f.svc.ConfirmRuleChange(ctx, f.account, "abc")
	require.NoError(t, err)
	assert.Equal(t, RulePurposeAllowance, res.Purpose, "a removed rule's purpose is still known")

	f.mock.ExpectQuery(sqlGetRuleByID).WillReturnError(sql.ErrNoRows)
	res, err = f.svc.ConfirmRuleChange(ctx, f.account, "abc")
	require.NoError(t, err)
	assert.Empty(t, res.Purpose)

	f.mock.ExpectQuery(sqlGetRuleByID).WillReturnError(errors.New("db down"))
	res, err = f.svc.ConfirmRuleChange(ctx, f.account, "abc")
	require.NoError(t, err, "a lookup failure only loses the detail")
	assert.Empty(t, res.Purpose)
	require.NoError(t, f.mock.ExpectationsWereMet())
}

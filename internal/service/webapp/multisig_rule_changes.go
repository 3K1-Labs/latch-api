package webapp

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/latch/backend/internal/service"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// Multisig proposal kinds that change who signs or how many must
// (context-rules guide §9.4). Each changes one thing: a signer change keeps
// the threshold, a threshold change keeps the signers. A change needing
// both can't land atomically today (the signers live on the account, the
// threshold on its policy, and a transaction calls one contract), so it is
// not offered until the contracts team ships a combined call (§8.4).
const (
	MultisigOpSetThreshold = "set_threshold"
	MultisigOpAddSigner    = "add_signer"
	MultisigOpRemoveSigner = "remove_signer"
)

// ErrMultisigRuleChangeInvalid is returned when a signer or threshold
// change would break the account (G9) or isn't a change at all.
var ErrMultisigRuleChangeInvalid = errors.New("invalid multisig signer or threshold change")

func multisigChangeInvalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMultisigRuleChangeInvalid, fmt.Sprintf(format, args...))
}

// NewMultisigMember is a signer to add: a passkey (webauthn) or a delegated
// G-address.
type NewMultisigMember struct {
	MemberType   string `json:"memberType"` // "webauthn" | "delegated"
	KeyDataHex   string `json:"keyDataHex,omitempty"`
	CredentialID string `json:"credentialId,omitempty"`
	GAddress     string `json:"gAddress,omitempty"`
	Label        string `json:"label,omitempty"`
}

type setThresholdParams struct {
	Threshold uint32 `json:"threshold"`
}

type removeSignerParams struct {
	MemberID string `json:"memberId"`
	SignerID uint32 `json:"signerId"`
}

// multisigRule returns the account's live Default rule carrying the
// registered threshold policy, and that policy's address.
func (s *MultisigProposalService) multisigRule(ctx context.Context, account string) (ContextRuleSummary, string, error) {
	policy, err := s.registry.Address(PolicyThreshold)
	if err != nil {
		return ContextRuleSummary{}, "", err
	}
	rules, _, err := s.contextRules.listAllContextRules(ctx, account)
	if err != nil {
		return ContextRuleSummary{}, "", fmt.Errorf("list context rules: %w", err)
	}
	for _, r := range rules {
		if !r.IsDefault {
			continue
		}
		for _, p := range r.Policies {
			if p == policy {
				return r, policy, nil
			}
		}
	}
	return ContextRuleSummary{}, "", fmt.Errorf("%w: no Default rule carries the threshold policy", ErrMultisigNoContextRule)
}

func (s *MultisigProposalService) memberSigner(memberType, keyDataHex, gAddress string) (xdr.ScVal, SignerRef, error) {
	switch memberType {
	case "webauthn":
		if !isValidWebauthnKeyDataHex(keyDataHex) {
			return xdr.ScVal{}, SignerRef{}, multisigChangeInvalid("keyDataHex is not a valid passkey key")
		}
		raw, err := hex.DecodeString(normalizeHex(keyDataHex))
		if err != nil {
			return xdr.ScVal{}, SignerRef{}, multisigChangeInvalid("keyDataHex is not hex")
		}
		val, err := buildExternalSignerScVal(s.webauthnVerifierAddress, raw)
		if err != nil {
			return xdr.ScVal{}, SignerRef{}, err
		}
		return val, externalSignerRef(s.webauthnVerifierAddress, normalizeHex(keyDataHex)), nil
	case "delegated":
		if !isValidGAddress(gAddress) {
			return xdr.ScVal{}, SignerRef{}, multisigChangeInvalid("gAddress is not a valid account address")
		}
		val, err := buildDelegatedSignerScVal(gAddress)
		if err != nil {
			return xdr.ScVal{}, SignerRef{}, err
		}
		return val, delegatedSignerRef(gAddress), nil
	default:
		return xdr.ScVal{}, SignerRef{}, multisigChangeInvalid("memberType must be webauthn or delegated")
	}
}

// signerIndex is where ref sits in rule.Signers, or -1.
func signerIndex(rule ContextRuleSummary, ref SignerRef) int {
	for i := range rule.Signers {
		one := ContextRuleSummary{Signers: rule.Signers[i : i+1]}
		if one.hasSigner(ref) {
			return i
		}
	}
	return -1
}

// buildSetThresholdOperation sets the threshold, keeping the signers.
func (s *MultisigProposalService) buildSetThresholdOperation(ctx context.Context, account string, threshold uint32) (proposalOperation, error) {
	rule, policy, err := s.multisigRule(ctx, account)
	if err != nil {
		return proposalOperation{}, err
	}
	if threshold == 0 || int(threshold) > len(rule.Signers) {
		return proposalOperation{}, multisigChangeInvalid("threshold must be between 1 and the %d signers", len(rule.Signers))
	}
	current, err := s.policyReader().GetThreshold(ctx, policy, rule.ID, account)
	if err != nil {
		return proposalOperation{}, fmt.Errorf("read current threshold: %w", err)
	}
	if current == threshold {
		return proposalOperation{}, multisigChangeInvalid("threshold is already %d", threshold)
	}
	fn, err := buildSetThreshold(policy, threshold, rule, account)
	if err != nil {
		return proposalOperation{}, err
	}
	params, err := json.Marshal(setThresholdParams{Threshold: threshold})
	if err != nil {
		return proposalOperation{}, fmt.Errorf("marshal operation params: %w", err)
	}
	return proposalOperation{HostFunction: fn, TargetContractID: policy, ParamsJSON: string(params)}, nil
}

// buildAddSignerOperation adds one signer to the multisig rule, keeping the
// threshold (so M-of-N becomes M-of-N+1).
func (s *MultisigProposalService) buildAddSignerOperation(ctx context.Context, account string, m NewMultisigMember) (proposalOperation, error) {
	rule, _, err := s.multisigRule(ctx, account)
	if err != nil {
		return proposalOperation{}, err
	}
	if m.MemberType == "webauthn" && m.CredentialID == "" {
		return proposalOperation{}, multisigChangeInvalid("credentialId is required for a passkey member")
	}
	val, ref, err := s.memberSigner(m.MemberType, m.KeyDataHex, m.GAddress)
	if err != nil {
		return proposalOperation{}, err
	}
	if rule.hasSigner(ref) {
		return proposalOperation{}, multisigChangeInvalid("this signer is already on the account")
	}
	if len(rule.Signers) >= maxRuleSigners {
		return proposalOperation{}, multisigChangeInvalid("the account already has the maximum %d signers", maxRuleSigners)
	}
	fn, err := buildAddSigner(account, rule.ID, val)
	if err != nil {
		return proposalOperation{}, err
	}
	params, err := json.Marshal(m)
	if err != nil {
		return proposalOperation{}, fmt.Errorf("marshal operation params: %w", err)
	}
	return proposalOperation{HostFunction: fn, TargetContractID: account, ParamsJSON: string(params)}, nil
}

// buildRemoveSignerOperation removes one member's signer, keeping the
// threshold. Refused when the remaining signers couldn't meet it: lower the
// threshold first (G2, G9).
func (s *MultisigProposalService) buildRemoveSignerOperation(ctx context.Context, account db.WebappMultisigAccount, memberID string) (proposalOperation, error) {
	id, err := uuid.Parse(memberID)
	if err != nil {
		return proposalOperation{}, fmt.Errorf("%w: memberId", ErrMultisigMissingField)
	}
	member, err := s.q.GetMultisigMemberByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && member.MultisigAccountID != account.ID) {
		return proposalOperation{}, ErrMultisigApprovalMemberNotFound
	}
	if err != nil {
		return proposalOperation{}, fmt.Errorf("get member: %w", err)
	}
	rule, policy, err := s.multisigRule(ctx, account.SmartAccountAddress)
	if err != nil {
		return proposalOperation{}, err
	}
	_, ref, err := s.memberSigner(member.MemberType, strOrEmpty(member.KeyDataHex), strOrEmpty(member.GAddress))
	if err != nil {
		return proposalOperation{}, err
	}
	i := signerIndex(rule, ref)
	if i < 0 || i >= len(rule.SignerIDs) {
		return proposalOperation{}, multisigChangeInvalid("this member's signer is not on the account")
	}
	threshold, err := s.policyReader().GetThreshold(ctx, policy, rule.ID, account.SmartAccountAddress)
	if err != nil {
		return proposalOperation{}, fmt.Errorf("read current threshold: %w", err)
	}
	if int(threshold) > len(rule.Signers)-1 {
		return proposalOperation{}, multisigChangeInvalid("removing a signer would leave %d signers for a threshold of %d; lower the threshold first", len(rule.Signers)-1, threshold)
	}
	fn, err := buildRemoveSigner(account.SmartAccountAddress, rule.ID, rule.SignerIDs[i])
	if err != nil {
		return proposalOperation{}, err
	}
	params, err := json.Marshal(removeSignerParams{MemberID: memberID, SignerID: rule.SignerIDs[i]})
	if err != nil {
		return proposalOperation{}, fmt.Errorf("marshal operation params: %w", err)
	}
	return proposalOperation{HostFunction: fn, TargetContractID: account.SmartAccountAddress, ParamsJSON: string(params)}, nil
}

func (s *MultisigProposalService) policyReader() *PolicyReader {
	return NewPolicyReader(s.soroban, s.rpcURL)
}

// reconstructRuleChange rebuilds a signer or threshold proposal for refresh,
// from its stored params and the account's current rule.
func (s *MultisigProposalService) reconstructRuleChange(ctx context.Context, account db.WebappMultisigAccount, kind, paramsJSON string) (proposalOperation, error) {
	switch kind {
	case MultisigOpSetThreshold:
		var p setThresholdParams
		if err := json.Unmarshal([]byte(paramsJSON), &p); err != nil {
			return proposalOperation{}, fmt.Errorf("decode stored operation params: %w", err)
		}
		return s.buildSetThresholdOperation(ctx, account.SmartAccountAddress, p.Threshold)
	case MultisigOpAddSigner:
		var m NewMultisigMember
		if err := json.Unmarshal([]byte(paramsJSON), &m); err != nil {
			return proposalOperation{}, fmt.Errorf("decode stored operation params: %w", err)
		}
		return s.buildAddSignerOperation(ctx, account.SmartAccountAddress, m)
	case MultisigOpRemoveSigner:
		var p removeSignerParams
		if err := json.Unmarshal([]byte(paramsJSON), &p); err != nil {
			return proposalOperation{}, fmt.Errorf("decode stored operation params: %w", err)
		}
		return s.buildRemoveSignerOperation(ctx, account, p.MemberID)
	default:
		return proposalOperation{}, ErrMultisigOperationUnsupported
	}
}

func isMultisigRuleChange(kind string) bool {
	return kind == MultisigOpSetThreshold || kind == MultisigOpAddSigner || kind == MultisigOpRemoveSigner
}

// applyRuleChange mirrors an executed signer or threshold change into the
// member and threshold rows, so later proposals pick approvals against the
// account as it now is. Runs only once the change has landed.
func (s *MultisigProposalService) applyRuleChange(ctx context.Context, account db.WebappMultisigAccount, kind, paramsJSON string) error {
	switch kind {
	case MultisigOpSetThreshold:
		var p setThresholdParams
		if err := json.Unmarshal([]byte(paramsJSON), &p); err != nil {
			return fmt.Errorf("decode stored operation params: %w", err)
		}
		if err := s.q.UpdateMultisigAccountThreshold(ctx, db.UpdateMultisigAccountThresholdParams{ID: account.ID, Threshold: int32(p.Threshold)}); err != nil { //nolint:gosec // threshold ≤ 15 signers
			return fmt.Errorf("update threshold: %w", err)
		}
	case MultisigOpAddSigner:
		var m NewMultisigMember
		if err := json.Unmarshal([]byte(paramsJSON), &m); err != nil {
			return fmt.Errorf("decode stored operation params: %w", err)
		}
		row := multisigMemberRow(account.ID, m)
		if m.MemberType == "webauthn" {
			if _, err := s.q.UpsertMultisigMemberByCredential(ctx, db.UpsertMultisigMemberByCredentialParams(row)); err != nil {
				return fmt.Errorf("add member: %w", err)
			}
		} else if _, err := s.q.UpsertMultisigMemberByGAddress(ctx, db.UpsertMultisigMemberByGAddressParams(row)); err != nil {
			return fmt.Errorf("add member: %w", err)
		}
	case MultisigOpRemoveSigner:
		var p removeSignerParams
		if err := json.Unmarshal([]byte(paramsJSON), &p); err != nil {
			return fmt.Errorf("decode stored operation params: %w", err)
		}
		id, err := uuid.Parse(p.MemberID)
		if err != nil {
			return fmt.Errorf("parse member id: %w", err)
		}
		if err := s.q.DeleteMultisigMember(ctx, db.DeleteMultisigMemberParams{ID: id, MultisigAccountID: account.ID}); err != nil {
			return fmt.Errorf("remove member: %w", err)
		}
	}
	return nil
}

func multisigMemberRow(accountID uuid.UUID, m NewMultisigMember) db.InsertMultisigMemberParams {
	return db.InsertMultisigMemberParams{
		ID:                uuid.New(),
		MultisigAccountID: accountID,
		MemberType:        m.MemberType,
		Label:             nullStr(m.Label),
		KeyDataHex:        nullStr(normalizeHex(m.KeyDataHex)),
		CredentialID:      nullStr(m.CredentialID),
		GAddress:          nullStr(m.GAddress),
		CreatedAt:         time.Now().UnixMilli(),
	}
}

// settleRuleChange applies an executed signer or threshold change once it
// has landed. If the submission is still pending when execute returns, the
// rows are left as they were and the gap is logged at Error: an operator
// must apply the change by hand once the transaction lands (the chain holds
// the truth).
func (s *MultisigProposalService) settleRuleChange(ctx context.Context, account db.WebappMultisigAccount, proposal db.WebappMultisigProposal, result SubmitResult) error {
	if !isMultisigRuleChange(proposal.OperationKind) {
		return nil
	}
	if result.Status != service.RPCStatusSuccess {
		slog.Error("multisig signer/threshold change submitted but not yet confirmed; member rows not updated",
			"smartAccountAddress", account.SmartAccountAddress, "proposalId", proposal.ID, "kind", proposal.OperationKind, "txHash", result.Hash)
		return nil
	}
	return s.applyRuleChange(ctx, account, proposal.OperationKind, proposal.OperationParamsJson)
}

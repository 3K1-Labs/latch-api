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
	live := s.contextRules.selectable(ctx)
	for _, r := range rules {
		if !r.IsDefault {
			continue
		}
		ok, err := live(r)
		if err != nil {
			return ContextRuleSummary{}, "", err
		}
		if !ok {
			continue // expired, or expiring before a change could land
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

// settleRuleChange mirrors an executed signer or threshold change into the
// member and threshold rows and re-indexes the account's rules. It reports
// whether that is done. When the transaction is still pending, or the row
// update fails, the proposal is flagged members_pending and
// ReconcilePendingRuleChanges applies it once the transaction has landed:
// the change itself is on chain either way, so this never fails execute.
func (s *MultisigProposalService) settleRuleChange(ctx context.Context, account db.WebappMultisigAccount, proposal db.WebappMultisigProposal, result SubmitResult) bool {
	if !isMultisigRuleChange(proposal.OperationKind) {
		return true
	}
	if result.Status != service.RPCStatusSuccess {
		slog.Warn("multisig signer/threshold change not yet confirmed; members will be reconciled once it lands",
			"smartAccountAddress", account.SmartAccountAddress, "proposalId", proposal.ID, "kind", proposal.OperationKind, "txHash", result.Hash)
		s.markMembersPending(ctx, proposal.ID, true)
		return false
	}
	if err := s.applyRuleChange(ctx, account, proposal.OperationKind, proposal.OperationParamsJson); err != nil {
		slog.Error("multisig signer/threshold change landed but updating its rows failed; will reconcile",
			"smartAccountAddress", account.SmartAccountAddress, "proposalId", proposal.ID, "kind", proposal.OperationKind, "err", err)
		s.markMembersPending(ctx, proposal.ID, true)
		return false
	}
	s.reindex(ctx, account.SmartAccountAddress)
	return true
}

func (s *MultisigProposalService) markMembersPending(ctx context.Context, proposalID uuid.UUID, pending bool) {
	if err := s.q.SetMultisigProposalMembersPending(ctx, db.SetMultisigProposalMembersPendingParams{ID: proposalID, MembersPending: pending}); err != nil {
		slog.Error("record multisig members_pending; fix the member rows by hand", "proposalId", proposalID, "pending", pending, "err", err)
	}
}

func (s *MultisigProposalService) reindex(ctx context.Context, account string) {
	if s.indexer == nil {
		return
	}
	if _, err := s.indexer.IndexAccount(ctx, account); err != nil {
		slog.Error("re-index after multisig rule change", "smartAccountAddress", account, "err", err)
	}
}

// multisigReconcileBatch bounds one reconcile pass; multisigReconcileGiveUp
// is how long after it was flagged a transaction the RPC can't find is
// waited for before the proposal is left to an operator.
const (
	multisigReconcileBatch  = 50
	multisigReconcileGiveUp = 24 * time.Hour
)

// ReconcilePendingRuleChanges applies executed signer/threshold changes
// whose rows weren't updated at execute: once a transaction has landed its
// change is applied and the account re-indexed; a failed transaction
// changed nothing and is cleared. It returns how many were applied.
func (s *MultisigProposalService) ReconcilePendingRuleChanges(ctx context.Context) (int, error) {
	pending, err := s.q.ListMultisigProposalsMembersPending(ctx, multisigReconcileBatch)
	if err != nil {
		return 0, fmt.Errorf("list pending multisig rule changes: %w", err)
	}
	applied := 0
	var errs []error
	for _, p := range pending {
		done, err := s.reconcileOne(ctx, p)
		if err != nil {
			errs = append(errs, fmt.Errorf("proposal %s: %w", p.ID, err))
			continue
		}
		if done {
			applied++
		}
	}
	return applied, errors.Join(errs...)
}

func (s *MultisigProposalService) reconcileOne(ctx context.Context, p db.ListMultisigProposalsMembersPendingRow) (bool, error) {
	if !p.ExecutedTxHash.Valid || p.ExecutedTxHash.String == "" {
		slog.Error("multisig proposal flagged members_pending without a transaction; fix by hand", "proposalId", p.ID)
		s.markMembersPending(ctx, p.ID, false)
		return false, nil
	}
	tx, err := s.soroban.GetTransaction(ctx, s.rpcURL, p.ExecutedTxHash.String)
	if err != nil {
		return false, fmt.Errorf("get transaction %s: %w", p.ExecutedTxHash.String, err)
	}
	switch tx.Status {
	case service.RPCStatusSuccess:
	case service.RPCStatusFailed:
		slog.Warn("multisig signer/threshold change failed on chain; nothing to apply", "proposalId", p.ID, "txHash", p.ExecutedTxHash.String)
		s.markMembersPending(ctx, p.ID, false)
		return false, nil
	default:
		// Measured from when execute flagged it: approvals can take days, so
		// the proposal's own age says nothing about the transaction's.
		flaggedAt := p.CreatedAt
		if p.MembersPendingAt.Valid {
			flaggedAt = p.MembersPendingAt.Int64
		}
		if time.Since(time.UnixMilli(flaggedAt)) > multisigReconcileGiveUp {
			slog.Error("multisig signer/threshold change never confirmed; fix the member rows by hand",
				"proposalId", p.ID, "txHash", p.ExecutedTxHash.String, "status", tx.Status)
			s.markMembersPending(ctx, p.ID, false)
		}
		return false, nil
	}
	account, err := s.q.GetMultisigAccountByID(ctx, p.MultisigAccountID)
	if err != nil {
		return false, fmt.Errorf("load multisig account: %w", err)
	}
	if err := s.applyRuleChange(ctx, account, p.OperationKind, p.OperationParamsJson); err != nil {
		return false, err
	}
	s.reindex(ctx, account.SmartAccountAddress)
	s.markMembersPending(ctx, p.ID, false)
	slog.Info("multisig signer/threshold change reconciled", "proposalId", p.ID, "kind", p.OperationKind)
	return true, nil
}

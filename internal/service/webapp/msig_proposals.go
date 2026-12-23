package webapp

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// msigProposalTTL is the spec's proposal and signature expiry (§8.3).
const msigProposalTTL = 17_280

var (
	errMsigProposalClosed  = msigErr(http.StatusConflict, "proposal_closed", "this proposal is closed; reload it")
	errMsigDigestMismatch  = msigErr(http.StatusConflict, "digest_mismatch", "the digest does not match this proposal; reload and verify again")
	errMsigThresholdNotMet = msigErr(http.StatusConflict, "threshold_not_met", "not enough valid approvals yet")
	errMsigSubmitting      = msigErr(http.StatusConflict, "already_submitting", "this proposal is already being submitted")
	errMsigUnsupportedOp   = msigErr(http.StatusBadRequest, "unsupported_operation", "this operation is not supported")
)

// MsigOperation is the spec's Operation: a summary only. Apps decode the
// transaction itself before showing or signing anything (§9 step 7).
type MsigOperation struct {
	Kind            string         `json:"kind"`
	TokenContractID string         `json:"tokenContractId,omitempty"`
	Recipient       string         `json:"recipient,omitempty"`
	Amount          string         `json:"amount,omitempty"`
	Threshold       int            `json:"threshold,omitempty"`
	Signer          *MsigSignerRef `json:"signer,omitempty"`
	SignerKey       string         `json:"signerKey,omitempty"`
}

type msigApprovalItem struct {
	SignerKey  string `json:"signerKey"`
	ApprovedAt int64  `json:"approvedAt"`
}

type msigRejectionItem struct {
	SignerKey  string `json:"signerKey"`
	RejectedAt int64  `json:"rejectedAt"`
}

// MsigProposalView is the spec's Proposal. The detail fields are set only
// on single-proposal responses.
type MsigProposalView struct {
	ID                 string              `json:"id"`
	WalletAddress      string              `json:"walletAddress"`
	Network            string              `json:"network"`
	Status             string              `json:"status"`
	Operation          MsigOperation       `json:"operation"`
	CreatedBy          string              `json:"createdBy"`
	CreatedAt          int64               `json:"createdAt"`
	Threshold          int                 `json:"threshold"`
	Approvals          []msigApprovalItem  `json:"approvals"`
	Rejections         []msigRejectionItem `json:"rejections"`
	ValidUntilLedger   int64               `json:"validUntilLedger"`
	ReplacesProposalID *string             `json:"replacesProposalId"`
	TxHash             *string             `json:"txHash"`
	FailureReason      *string             `json:"failureReason"`

	TxXdr                string   `json:"txXdr,omitempty"`
	AuthEntriesXdr       []string `json:"authEntriesXdr,omitempty"`
	WalletAuthEntryIndex *int     `json:"walletAuthEntryIndex,omitempty"`
	ContextRuleIDs       []uint32 `json:"contextRuleIds,omitempty"`
	AuthDigestHex        string   `json:"authDigestHex,omitempty"`
}

// MsigApprovalInput is the spec's ApprovalBody; one signature field is set.
type MsigApprovalInput struct {
	SignerKey      string              `json:"signerKey"`
	AuthDigestHex  string              `json:"authDigestHex"`
	Assertion      *MsigProofAssertion `json:"assertion,omitempty"`
	SignatureHex   string              `json:"signatureHex,omitempty"`
	SignedEntryXdr string              `json:"signedEntryXdr,omitempty"`
}

func isOpen(status string) bool { return status == "pending" || status == "ready" }

func (s *MsigService) proposalView(ctx context.Context, p db.MsigProposal, detail bool) (MsigProposalView, error) {
	var op MsigOperation
	if err := json.Unmarshal(p.OperationJson, &op); err != nil {
		return MsigProposalView{}, fmt.Errorf("decode operation: %w", err)
	}
	approvals, err := s.q.MsigListApprovals(ctx, p.ID)
	if err != nil {
		return MsigProposalView{}, fmt.Errorf("list approvals: %w", err)
	}
	rejections, err := s.q.MsigListRejections(ctx, p.ID)
	if err != nil {
		return MsigProposalView{}, fmt.Errorf("list rejections: %w", err)
	}
	v := MsigProposalView{
		ID: p.ID.String(), WalletAddress: p.WalletAddress, Network: p.Network, Status: p.Status, Operation: op,
		CreatedBy: p.CreatedBy, CreatedAt: p.CreatedAt, Threshold: int(p.Threshold), ValidUntilLedger: p.ValidUntilLedger,
		TxHash: strPtr(p.TxHash), FailureReason: strPtr(p.FailureReason),
		Approvals: []msigApprovalItem{}, Rejections: []msigRejectionItem{},
	}
	if p.ReplacesProposalID.Valid {
		id := p.ReplacesProposalID.UUID.String()
		v.ReplacesProposalID = &id
	}
	// Only complete approvals count or show (§8.5). Signatures never leave
	// the server.
	for _, a := range approvals {
		if a.ApprovedAt.Valid {
			v.Approvals = append(v.Approvals, msigApprovalItem{SignerKey: a.SignerKey, ApprovedAt: a.ApprovedAt.Int64})
		}
	}
	for _, r := range rejections {
		v.Rejections = append(v.Rejections, msigRejectionItem{SignerKey: r.SignerKey, RejectedAt: r.RejectedAt})
	}
	if detail {
		if err := json.Unmarshal(p.AuthEntriesJson, &v.AuthEntriesXdr); err != nil {
			return MsigProposalView{}, fmt.Errorf("decode auth entries: %w", err)
		}
		if err := json.Unmarshal(p.ContextRuleIdsJson, &v.ContextRuleIDs); err != nil {
			return MsigProposalView{}, fmt.Errorf("decode rule ids: %w", err)
		}
		idx := int(p.WalletAuthEntryIndex)
		v.TxXdr, v.WalletAuthEntryIndex, v.AuthDigestHex = p.TxXdr, &idx, p.AuthDigestHex
	}
	return v, nil
}

// ── create ─────────────────────────────────────────────────────────────────

func (s *MsigService) buildOperation(ctx context.Context, cfg MultisigChainConfig, op MsigOperation) (proposalOperation, MsigOperation, error) {
	addr := cfg.Address
	switch op.Kind {
	case "sac_transfer":
		if !strkey.IsValidContractAddress(op.TokenContractID) {
			return proposalOperation{}, op, msigBadRequest("tokenContractId is not a contract address")
		}
		if !isValidGAddress(op.Recipient) && !strkey.IsValidContractAddress(op.Recipient) {
			return proposalOperation{}, op, msigBadRequest("recipient is not an address")
		}
		if op.Recipient == addr {
			return proposalOperation{}, op, msigBadRequest("recipient is this wallet")
		}
		amount, ok := new(big.Int).SetString(op.Amount, 10)
		if !ok || amount.Sign() <= 0 || amount.BitLen() > 126 {
			return proposalOperation{}, op, msigBadRequest("amount must be a positive whole number of base units")
		}
		hi, lo, err := parseAmountToI128(op.Amount, 0)
		if err != nil {
			return proposalOperation{}, op, msigBadRequest("amount is not valid")
		}
		balHi, balLo, err := s.proposals.balances.FetchSACBalance(ctx, op.TokenContractID, addr)
		if err != nil {
			return proposalOperation{}, op, errMsigChainUnavailable
		}
		if i128LessThan(balHi, balLo, hi, lo) {
			return proposalOperation{}, op, msigErr(http.StatusBadRequest, "insufficient_balance", "the wallet holds %s of this token", formatI128Raw(balHi, balLo))
		}
		from, err := scAddress(addr)
		if err != nil {
			return proposalOperation{}, op, err
		}
		to, err := scAddress(op.Recipient)
		if err != nil {
			return proposalOperation{}, op, msigBadRequest("recipient is not an address")
		}
		contractID, err := contractIDFromAddress(op.TokenContractID)
		if err != nil {
			return proposalOperation{}, op, msigBadRequest("tokenContractId is not valid")
		}
		clean := MsigOperation{Kind: op.Kind, TokenContractID: op.TokenContractID, Recipient: op.Recipient, Amount: amount.String()}
		return proposalOperation{
			HostFunction:     invokeContractHostFunction(contractID, "transfer", from, to, scI128(hi, lo)),
			TargetContractID: op.TokenContractID,
		}, clean, nil

	case "set_threshold":
		if op.Threshold < 1 || op.Threshold > len(cfg.Owners) {
			return proposalOperation{}, op, msigBadRequest("threshold must be between 1 and %d", len(cfg.Owners))
		}
		if op.Threshold == int(cfg.Threshold) {
			return proposalOperation{}, op, msigBadRequest("the threshold is already %d", op.Threshold)
		}
		rule, policy, err := s.proposals.multisigRule(ctx, addr)
		if err != nil || rule.ID != cfg.RuleID || policy != cfg.ThresholdPolicy {
			return proposalOperation{}, op, errMsigChainUnavailable
		}
		fn, err := buildSetThreshold(policy, uint32(op.Threshold), rule, addr) //nolint:gosec // bounded above
		if err != nil {
			return proposalOperation{}, op, err
		}
		return proposalOperation{HostFunction: fn, TargetContractID: policy}, MsigOperation{Kind: op.Kind, Threshold: op.Threshold}, nil

	case "add_signer":
		if op.Signer == nil {
			return proposalOperation{}, op, msigBadRequest("signer is required")
		}
		key, err := op.Signer.signerKey()
		if err != nil || key == msigDiscoverable {
			return proposalOperation{}, op, msigBadRequest("signer is not valid")
		}
		if _, ok := cfg.Owner(key); ok {
			return proposalOperation{}, op, errMsigDuplicateOwner
		}
		if len(cfg.Owners) >= msigMaxOwners {
			return proposalOperation{}, op, msigBadRequest("the wallet already has %d owners", msigMaxOwners)
		}
		// Only a key proved through an owner invite for this wallet (§12).
		if _, err := s.q.MsigOwnerInviteUsedBy(ctx, db.MsigOwnerInviteUsedByParams{
			WalletAddress: sql.NullString{String: addr, Valid: true}, UsedBySignerKey: sql.NullString{String: key, Valid: true},
		}); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return proposalOperation{}, op, msigBadRequest("the new owner must first join with an owner invite")
			}
			return proposalOperation{}, op, fmt.Errorf("check owner invite: %w", err)
		}
		ref, _ := signerRefFromKey(key)
		var val xdr.ScVal
		switch ref.Kind {
		case OwnerKindWebauthn:
			raw, _ := hex.DecodeString(ref.KeyDataHex)
			val, err = buildExternalSignerScVal(s.proposals.webauthnVerifierAddress, raw)
		case OwnerKindEd25519:
			if s.ed25519Ver == "" {
				return proposalOperation{}, op, errMsigUnsupportedOp
			}
			raw, _ := hex.DecodeString(ref.PublicKeyHex)
			val, err = buildExternalSignerScVal(s.ed25519Ver, raw)
		case OwnerKindDelegated:
			val, err = buildDelegatedSignerScVal(ref.GAddress)
		}
		if err != nil {
			return proposalOperation{}, op, err
		}
		fn, err := buildAddSigner(addr, cfg.RuleID, val)
		if err != nil {
			return proposalOperation{}, op, err
		}
		return proposalOperation{HostFunction: fn, TargetContractID: addr}, MsigOperation{Kind: op.Kind, Signer: &ref}, nil

	case "remove_signer":
		o, ok := cfg.Owner(op.SignerKey)
		if !ok || o.SignerID == nil {
			return proposalOperation{}, op, msigBadRequest("that key is not an owner")
		}
		remaining := len(cfg.Owners) - 1
		if remaining < minAccountSigners {
			return proposalOperation{}, op, msigBadRequest("a wallet needs at least %d owners", minAccountSigners)
		}
		if int(cfg.Threshold) > remaining {
			return proposalOperation{}, op, msigBadRequest("removing this owner would leave %d owners for a threshold of %d; lower the threshold first", remaining, cfg.Threshold)
		}
		fn, err := buildRemoveSigner(addr, cfg.RuleID, *o.SignerID)
		if err != nil {
			return proposalOperation{}, op, err
		}
		return proposalOperation{HostFunction: fn, TargetContractID: addr}, MsigOperation{Kind: op.Kind, SignerKey: o.SignerKey}, nil
	}
	return proposalOperation{}, op, errMsigUnsupportedOp
}

// CreateProposal builds a proposal on the wallet's Default rule. It never
// changes afterwards.
func (s *MsigService) CreateProposal(ctx context.Context, sess MsigSession, walletAddress string, op MsigOperation, createdBy, replacesID string) (MsigProposalView, error) {
	cfg, mine, err := s.requireOwner(ctx, sess, walletAddress)
	if err != nil {
		return MsigProposalView{}, err
	}
	creator := ""
	for _, k := range mine {
		if sameOwner(k, createdBy) {
			creator = k
		}
	}
	if creator == "" {
		return MsigProposalView{}, errMsigNotProved
	}
	var replaces uuid.NullUUID
	if replacesID != "" {
		id, err := uuid.Parse(replacesID)
		if err != nil {
			return MsigProposalView{}, msigBadRequest("replacesProposalId is not valid")
		}
		old, err := s.q.MsigGetProposal(ctx, id)
		if err != nil || old.WalletAddress != walletAddress {
			return MsigProposalView{}, errMsigNotFound
		}
		replaces = uuid.NullUUID{UUID: id, Valid: true}
	}

	built, clean, err := s.buildOperation(ctx, cfg, op)
	if err != nil {
		return MsigProposalView{}, err
	}
	art, err := s.proposals.simulateWithRule(ctx, walletAddress, built, cfg.RuleID, msigProposalTTL)
	if err != nil {
		return MsigProposalView{}, msigBadRequest("the transaction could not be built: %v", err)
	}
	entries, err := normalizeAuthEntries(art.AuthEntriesB64)
	if err != nil {
		return MsigProposalView{}, fmt.Errorf("decode auth entries: %w", err)
	}
	ruleIDs := contextRuleIDsForEntry(entries[art.SmartAccountAuthEntryIndex], cfg.RuleID)
	opJSON, _ := json.Marshal(clean)
	entriesJSON, _ := json.Marshal(art.AuthEntriesB64)
	ruleJSON, _ := json.Marshal(ruleIDs)
	id := uuid.New()
	if err := s.q.MsigInsertProposal(ctx, db.MsigInsertProposalParams{
		ID: id, WalletAddress: walletAddress, Network: s.network, OperationJson: opJSON, CreatedBy: creator,
		Threshold: int32(cfg.Threshold), TxXdr: art.TxXdrB64, AuthEntriesJson: entriesJSON, //nolint:gosec // threshold ≤ owners
		WalletAuthEntryIndex: int32(art.SmartAccountAuthEntryIndex), ContextRuleIdsJson: ruleJSON, //nolint:gosec // small index
		AuthDigestHex: art.AuthDigestHex, ValidUntilLedger: int64(art.ValidUntilLedger), ReplacesProposalID: replaces,
		CreatedAt: s.nowMs(),
	}); err != nil {
		return MsigProposalView{}, fmt.Errorf("store proposal: %w", err)
	}
	p, err := s.q.MsigGetProposal(ctx, id)
	if err != nil {
		return MsigProposalView{}, fmt.Errorf("get proposal: %w", err)
	}
	return s.proposalView(ctx, p, true)
}

// ── read ───────────────────────────────────────────────────────────────────

// ListProposals lists proposals for one wallet, or for every indexed wallet
// the session's keys own. cursor is the createdAt of the last item seen.
func (s *MsigService) ListProposals(ctx context.Context, sess MsigSession, wallet, status, cursor string) ([]MsigProposalView, string, error) {
	var addrs []string
	if wallet != "" {
		if _, _, err := s.requireOwner(ctx, sess, wallet); err != nil {
			return nil, "", err
		}
		addrs = []string{wallet}
	} else {
		wallets, err := s.ListWallets(ctx, sess)
		if err != nil {
			return nil, "", err
		}
		for _, w := range wallets {
			addrs = append(addrs, w.Address)
		}
	}
	if len(addrs) == 0 {
		return []MsigProposalView{}, "", nil
	}
	before, _ := strconv.ParseInt(cursor, 10, 64)
	const limit = 50
	rows, err := s.q.MsigListProposals(ctx, db.MsigListProposalsParams{Addresses: strings.Join(addrs, ","), Status: status, Before: before, RowLimit: limit})
	if err != nil {
		return nil, "", fmt.Errorf("list proposals: %w", err)
	}
	out := make([]MsigProposalView, 0, len(rows))
	for _, p := range rows {
		v, err := s.proposalView(ctx, p, false)
		if err != nil {
			return nil, "", err
		}
		out = append(out, v)
	}
	next := ""
	if len(rows) == limit {
		next = strconv.FormatInt(rows[len(rows)-1].CreatedAt, 10)
	}
	return out, next, nil
}

func (s *MsigService) loadProposal(ctx context.Context, id string) (db.MsigProposal, error) {
	pid, err := uuid.Parse(id)
	if err != nil {
		return db.MsigProposal{}, errMsigNotFound
	}
	p, err := s.q.MsigGetProposal(ctx, pid)
	if errors.Is(err, sql.ErrNoRows) {
		return db.MsigProposal{}, errMsigNotFound
	}
	if err != nil {
		return db.MsigProposal{}, fmt.Errorf("get proposal: %w", err)
	}
	return p, nil
}

// expireIfPast closes an open proposal whose authorization has expired.
func (s *MsigService) expireIfPast(ctx context.Context, p db.MsigProposal, latestLedger uint32) db.MsigProposal {
	if isOpen(p.Status) && p.ValidUntilLedger <= int64(latestLedger) {
		p.Status = "expired"
		_ = s.q.MsigSetProposalStatus(ctx, db.MsigSetProposalStatusParams{ID: p.ID, Status: p.Status, TxHash: p.TxHash, FailureReason: p.FailureReason, UpdatedAt: s.nowMs()})
	}
	return p
}

// GetProposal returns one proposal, with its transaction, for an owner.
func (s *MsigService) GetProposal(ctx context.Context, sess MsigSession, id string) (MsigProposalView, error) {
	p, err := s.loadProposal(ctx, id)
	if err != nil {
		return MsigProposalView{}, err
	}
	cfg, _, err := s.requireOwner(ctx, sess, p.WalletAddress)
	if err != nil {
		if errors.Is(err, errMsigNotOwner) {
			return MsigProposalView{}, errMsigNotFound
		}
		return MsigProposalView{}, err
	}
	return s.proposalView(ctx, s.expireIfPast(ctx, p, cfg.LatestLedger), true)
}

// ── approve / reject / cancel ──────────────────────────────────────────────

// countComplete counts complete approvals from current owners.
func countComplete(approvals []db.MsigApproval, cfg MultisigChainConfig) int {
	n := 0
	for _, a := range approvals {
		if _, ok := cfg.Owner(a.SignerKey); ok && a.ApprovedAt.Valid {
			n++
		}
	}
	return n
}

// Approve stores a verified approval. A valid signature proves the key by
// itself, so no session proof is needed; the key must still be an owner.
func (s *MsigService) Approve(ctx context.Context, id string, in MsigApprovalInput) (MsigProposalView, error) {
	p, err := s.loadProposal(ctx, id)
	if err != nil {
		return MsigProposalView{}, err
	}
	cfg, err := s.readChain(ctx, p.WalletAddress, false)
	if err != nil {
		return MsigProposalView{}, err
	}
	if p = s.expireIfPast(ctx, p, cfg.LatestLedger); !isOpen(p.Status) {
		return MsigProposalView{}, errMsigProposalClosed
	}
	if !strings.EqualFold(in.AuthDigestHex, p.AuthDigestHex) {
		return MsigProposalView{}, errMsigDigestMismatch
	}
	owner, ok := cfg.Owner(in.SignerKey)
	if !ok {
		return MsigProposalView{}, errMsigNotOwner
	}
	digest, err := hex.DecodeString(p.AuthDigestHex)
	if err != nil || len(digest) != 32 {
		return MsigProposalView{}, fmt.Errorf("stored digest is not 32 bytes")
	}

	row := db.MsigUpsertApprovalParams{ProposalID: p.ID, SignerKey: owner.SignerKey, Kind: owner.Kind, ApprovedAt: sql.NullInt64{Int64: s.nowMs(), Valid: true}}
	switch owner.Kind {
	case OwnerKindWebauthn:
		if in.Assertion == nil {
			return MsigProposalView{}, errMsigInvalidSignature
		}
		sigHex, err := webauthnSigDataXdrHexFromAssertion(in.Assertion.AuthenticatorData, in.Assertion.ClientDataJSON, in.Assertion.Signature)
		if err != nil {
			return MsigProposalView{}, errMsigInvalidSignature
		}
		if verifyWebauthnApproval(sigHex, owner.KeyDataHex, digest) != nil {
			return MsigProposalView{}, errMsigInvalidSignature
		}
		row.SignatureHex = sql.NullString{String: sigHex, Valid: true}
	case OwnerKindEd25519:
		if verifyEd25519Approval(owner.PublicKeyHex, in.SignatureHex, digest) != nil {
			return MsigProposalView{}, errMsigInvalidSignature
		}
		row.SignatureHex = sql.NullString{String: normalizeHex(in.SignatureHex), Valid: true}
	case OwnerKindDelegated:
		existing, err := s.q.MsigListApprovals(ctx, p.ID)
		if err != nil {
			return MsigProposalView{}, fmt.Errorf("list approvals: %w", err)
		}
		tmpl := ""
		for _, a := range existing {
			if a.SignerKey == owner.SignerKey {
				tmpl = a.DelegatedTemplateXdr.String
			}
		}
		if tmpl == "" {
			return MsigProposalView{}, msigBadRequest("request the entry to sign first")
		}
		// Checks the entry is the one issued, apart from its signature, and
		// that the G… key signed it.
		if verifyDelegatedSignature(tmpl, in.SignedEntryXdr, owner.GAddress, s.passphrase) != nil {
			return MsigProposalView{}, errMsigInvalidSignature
		}
		row.DelegatedTemplateXdr = sql.NullString{String: tmpl, Valid: true}
		row.DelegatedSignedEntry = sql.NullString{String: in.SignedEntryXdr, Valid: true}
	default:
		return MsigProposalView{}, errMsigUnsupportedOp
	}

	err = s.withTx(ctx, func(q *db.Queries) error {
		locked, err := q.MsigGetProposalForUpdate(ctx, p.ID)
		if err != nil {
			return fmt.Errorf("lock proposal: %w", err)
		}
		if !isOpen(locked.Status) {
			return errMsigProposalClosed
		}
		if locked.Status == "pending" {
			// Changing from reject to approve is allowed while pending.
			if err := q.MsigDeleteRejection(ctx, db.MsigDeleteRejectionParams{ProposalID: p.ID, SignerKey: owner.SignerKey}); err != nil {
				return fmt.Errorf("delete rejection: %w", err)
			}
		}
		if err := q.MsigUpsertApproval(ctx, row); err != nil {
			return fmt.Errorf("store approval: %w", err)
		}
		approvals, err := q.MsigListApprovals(ctx, p.ID)
		if err != nil {
			return fmt.Errorf("list approvals: %w", err)
		}
		if locked.Status == "pending" && countComplete(approvals, cfg) >= int(cfg.Threshold) {
			return q.MsigSetProposalStatus(ctx, db.MsigSetProposalStatusParams{ID: p.ID, Status: "ready", TxHash: locked.TxHash, FailureReason: locked.FailureReason, UpdatedAt: s.nowMs()})
		}
		return nil
	})
	if err != nil {
		return MsigProposalView{}, err
	}
	p, err = s.loadProposal(ctx, id)
	if err != nil {
		return MsigProposalView{}, err
	}
	return s.proposalView(ctx, p, false)
}

// DelegatedEntry issues the separate entry a G… owner signs.
func (s *MsigService) DelegatedEntry(ctx context.Context, id, signerKey string) (entryXdr, preimageXdr string, err error) {
	p, err := s.loadProposal(ctx, id)
	if err != nil {
		return "", "", err
	}
	cfg, err := s.readChain(ctx, p.WalletAddress, false)
	if err != nil {
		return "", "", err
	}
	if p = s.expireIfPast(ctx, p, cfg.LatestLedger); !isOpen(p.Status) {
		return "", "", errMsigProposalClosed
	}
	owner, ok := cfg.Owner(signerKey)
	if !ok {
		return "", "", errMsigNotOwner
	}
	if owner.Kind != OwnerKindDelegated {
		return "", "", msigBadRequest("only an address owner signs a separate entry")
	}
	var entriesB64 []string
	var ruleIDs []uint32
	if json.Unmarshal(p.AuthEntriesJson, &entriesB64) != nil || json.Unmarshal(p.ContextRuleIdsJson, &ruleIDs) != nil {
		return "", "", fmt.Errorf("decode stored proposal")
	}
	entries, err := normalizeAuthEntries(entriesB64)
	if err != nil {
		return "", "", fmt.Errorf("decode auth entries: %w", err)
	}
	tmpl, err := buildDelegatedCheckAuthTemplate(s.passphrase, p.WalletAddress, owner.GAddress, entries[p.WalletAuthEntryIndex], ruleIDs, uint32(p.ValidUntilLedger)) //nolint:gosec // ledger fits u32
	if err != nil {
		return "", "", fmt.Errorf("build entry: %w", err)
	}
	if tmpl.AuthDigestHex != p.AuthDigestHex {
		return "", "", fmt.Errorf("delegated entry digest differs from the proposal")
	}
	if err := s.q.MsigUpsertApproval(ctx, db.MsigUpsertApprovalParams{
		ProposalID: p.ID, SignerKey: owner.SignerKey, Kind: owner.Kind,
		DelegatedTemplateXdr: sql.NullString{String: tmpl.EntryTemplateXdrBase64, Valid: true},
	}); err != nil {
		return "", "", fmt.Errorf("store entry: %w", err)
	}
	return tmpl.EntryTemplateXdrBase64, tmpl.PreimageXdrBase64, nil
}

func (s *MsigService) ownerAction(ctx context.Context, sess MsigSession, id, signerKey string) (db.MsigProposal, MultisigChainConfig, string, error) {
	p, err := s.loadProposal(ctx, id)
	if err != nil {
		return db.MsigProposal{}, MultisigChainConfig{}, "", err
	}
	cfg, mine, err := s.requireOwner(ctx, sess, p.WalletAddress)
	if err != nil {
		return db.MsigProposal{}, MultisigChainConfig{}, "", err
	}
	key := ""
	for _, k := range mine {
		if sameOwner(k, signerKey) {
			key = k
		}
	}
	if key == "" {
		return db.MsigProposal{}, MultisigChainConfig{}, "", errMsigNotProved
	}
	if p = s.expireIfPast(ctx, p, cfg.LatestLedger); !isOpen(p.Status) {
		return db.MsigProposal{}, MultisigChainConfig{}, "", errMsigProposalClosed
	}
	return p, cfg, key, nil
}

// Reject records an owner's rejection, closing the proposal once too few
// owners remain who could approve it (§8.3).
func (s *MsigService) Reject(ctx context.Context, sess MsigSession, id, signerKey string) (MsigProposalView, error) {
	p, cfg, key, err := s.ownerAction(ctx, sess, id, signerKey)
	if err != nil {
		return MsigProposalView{}, err
	}
	err = s.withTx(ctx, func(q *db.Queries) error {
		locked, err := q.MsigGetProposalForUpdate(ctx, p.ID)
		if err != nil {
			return fmt.Errorf("lock proposal: %w", err)
		}
		if !isOpen(locked.Status) {
			return errMsigProposalClosed
		}
		approvals, err := q.MsigListApprovals(ctx, p.ID)
		if err != nil {
			return fmt.Errorf("list approvals: %w", err)
		}
		for _, a := range approvals {
			if a.SignerKey == key && a.ApprovedAt.Valid {
				// Changing an approval to a rejection is allowed only while pending.
				if locked.Status != "pending" {
					return errMsigProposalClosed
				}
				if err := q.MsigDeleteApproval(ctx, db.MsigDeleteApprovalParams{ProposalID: p.ID, SignerKey: key}); err != nil {
					return fmt.Errorf("delete approval: %w", err)
				}
			}
		}
		if err := q.MsigInsertRejection(ctx, db.MsigInsertRejectionParams{ProposalID: p.ID, SignerKey: key, RejectedAt: s.nowMs()}); err != nil {
			return fmt.Errorf("store rejection: %w", err)
		}
		rejections, err := q.MsigListRejections(ctx, p.ID)
		if err != nil {
			return fmt.Errorf("list rejections: %w", err)
		}
		current := 0
		for _, r := range rejections {
			if _, ok := cfg.Owner(r.SignerKey); ok {
				current++
			}
		}
		if current > len(cfg.Owners)-int(cfg.Threshold) {
			return q.MsigSetProposalStatus(ctx, db.MsigSetProposalStatusParams{ID: p.ID, Status: "rejected", TxHash: locked.TxHash, FailureReason: locked.FailureReason, UpdatedAt: s.nowMs()})
		}
		return nil
	})
	if err != nil {
		return MsigProposalView{}, err
	}
	p, err = s.loadProposal(ctx, id)
	if err != nil {
		return MsigProposalView{}, err
	}
	return s.proposalView(ctx, p, false)
}

// Cancel closes a proposal; only its creator can. Signatures already given
// stay valid on chain until they expire (§8.4).
func (s *MsigService) Cancel(ctx context.Context, sess MsigSession, id, signerKey string) (MsigProposalView, error) {
	p, _, key, err := s.ownerAction(ctx, sess, id, signerKey)
	if err != nil {
		return MsigProposalView{}, err
	}
	if !sameOwner(key, p.CreatedBy) {
		return MsigProposalView{}, msigErr(http.StatusForbidden, "not_an_owner", "only the proposal's creator can cancel it")
	}
	p.Status = "cancelled"
	if err := s.q.MsigSetProposalStatus(ctx, db.MsigSetProposalStatusParams{ID: p.ID, Status: p.Status, TxHash: p.TxHash, FailureReason: p.FailureReason, UpdatedAt: s.nowMs()}); err != nil {
		return MsigProposalView{}, fmt.Errorf("cancel: %w", err)
	}
	return s.proposalView(ctx, p, false)
}

// ── submit ─────────────────────────────────────────────────────────────────

type msigDelegatedSigned struct {
	gAddress string
	entry    xdr.SorobanAuthorizationEntry
}

// msigAssembleEntries puts the picked approvals into the wallet's entry and
// appends each delegated owner's signed entry.
func msigAssembleEntries(entries []xdr.SorobanAuthorizationEntry, idx int, ruleIDs []uint32, externals []WebauthnApprovalInput, delegated []msigDelegatedSigned) ([]xdr.SorobanAuthorizationEntry, error) {
	if idx < 0 || idx >= len(entries) {
		return nil, ErrMultisigSmartAccountEntryIndex
	}
	inputs := make([]DelegatedApprovalInput, len(delegated))
	for i, d := range delegated {
		inputs[i] = DelegatedApprovalInput{GAddress: d.gAddress}
	}
	payload, err := buildMultisigAuthPayload(ruleIDs, externals, inputs)
	if err != nil {
		return nil, fmt.Errorf("build auth payload: %w", err)
	}
	wallet := entries[idx]
	if wallet.Credentials.Type != xdr.SorobanCredentialsTypeSorobanCredentialsAddress || wallet.Credentials.Address == nil {
		return nil, ErrNotAddressCredentials
	}
	creds := *wallet.Credentials.Address
	creds.Signature = payload
	wallet.Credentials.Address = &creds

	out := []xdr.SorobanAuthorizationEntry{wallet}
	for i, e := range entries {
		if i != idx && !isUnsignedAddressAuthEntry(e) {
			out = append(out, e)
		}
	}
	for _, d := range delegated {
		out = append(out, d.entry)
	}
	return out, nil
}

// Submit sends a ready proposal. Only one submission runs at a time; owners
// and threshold are read from chain again, and approvals from removed
// owners are ignored.
func (s *MsigService) Submit(ctx context.Context, sess MsigSession, id string) (MsigProposalView, error) {
	p, err := s.loadProposal(ctx, id)
	if err != nil {
		return MsigProposalView{}, err
	}
	if _, _, err := s.requireOwner(ctx, sess, p.WalletAddress); err != nil {
		return MsigProposalView{}, err
	}
	if _, err := s.q.MsigClaimProposalSubmit(ctx, db.MsigClaimProposalSubmitParams{ID: p.ID, Now: s.nowMs()}); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return MsigProposalView{}, fmt.Errorf("claim submit: %w", err)
		}
		switch p.Status {
		case "submitting":
			return MsigProposalView{}, errMsigSubmitting
		case "pending":
			return MsigProposalView{}, errMsigThresholdNotMet
		}
		return MsigProposalView{}, errMsigProposalClosed
	}
	setStatus := func(status, hash, reason string) {
		_ = s.q.MsigSetProposalStatus(ctx, db.MsigSetProposalStatusParams{
			ID: p.ID, Status: status, TxHash: sql.NullString{String: hash, Valid: hash != ""},
			FailureReason: sql.NullString{String: reason, Valid: reason != ""}, UpdatedAt: s.nowMs(),
		})
	}

	cfg, err := s.readChain(ctx, p.WalletAddress, true)
	if err != nil {
		setStatus("ready", "", "")
		return MsigProposalView{}, err
	}
	if int64(cfg.LatestLedger) >= p.ValidUntilLedger {
		setStatus("expired", "", "")
		return MsigProposalView{}, errMsigProposalClosed
	}
	approvals, err := s.q.MsigListApprovals(ctx, p.ID)
	if err != nil {
		setStatus("ready", "", "")
		return MsigProposalView{}, fmt.Errorf("list approvals: %w", err)
	}
	var ruleIDs []uint32
	var entriesB64 []string
	if json.Unmarshal(p.ContextRuleIdsJson, &ruleIDs) != nil || json.Unmarshal(p.AuthEntriesJson, &entriesB64) != nil {
		setStatus("ready", "", "")
		return MsigProposalView{}, fmt.Errorf("decode stored proposal")
	}
	var externals []WebauthnApprovalInput
	var delegated []msigDelegatedSigned
	need := int(cfg.Threshold)
	for _, a := range approvals {
		if len(externals)+len(delegated) >= need {
			break
		}
		o, ok := cfg.Owner(a.SignerKey)
		if !ok || !a.ApprovedAt.Valid {
			continue
		}
		switch o.Kind {
		case OwnerKindWebauthn, OwnerKindEd25519:
			// Each external owner under the verifier the chain records for it.
			externals = append(externals, WebauthnApprovalInput{VerifierAddress: o.VerifierAddress, KeyDataHex: o.KeyDataHex, SigDataXdrHex: a.SignatureHex.String})
		case OwnerKindDelegated:
			signed, err := applyDelegatedSignature(a.DelegatedTemplateXdr.String, a.DelegatedSignedEntry.String, o.GAddress)
			if err != nil {
				continue
			}
			delegated = append(delegated, msigDelegatedSigned{gAddress: o.GAddress, entry: signed})
		}
	}
	if len(externals)+len(delegated) < need {
		// The threshold rose or an owner was removed: it can't go through as is.
		setStatus("pending", "", "")
		return MsigProposalView{}, errMsigThresholdNotMet
	}
	entries, err := normalizeAuthEntries(entriesB64)
	if err != nil {
		setStatus("ready", "", "")
		return MsigProposalView{}, fmt.Errorf("decode auth entries: %w", err)
	}
	final, err := msigAssembleEntries(entries, int(p.WalletAuthEntryIndex), ruleIDs, externals, delegated)
	if err != nil {
		setStatus("ready", "", "")
		return MsigProposalView{}, err
	}
	result, err := s.txSvc.SubmitAuthEntries(ctx, p.TxXdr, final)
	if err != nil {
		slog.Error("multisig v2 submit failed", "proposalId", p.ID, "err", err)
		setStatus("failed", result.Hash, "the transaction failed: "+err.Error())
	} else {
		setStatus("executed", result.Hash, "")
		var op MsigOperation
		if json.Unmarshal(p.OperationJson, &op) == nil && op.Kind != "sac_transfer" {
			// Owners or threshold changed: re-index so lists and checks see it.
			s.forgetChain(p.WalletAddress)
			if _, err := s.indexer.IndexAccount(ctx, p.WalletAddress); err != nil {
				slog.Warn("re-index after multisig change", "smartAccountAddress", p.WalletAddress, "err", err)
			}
		}
	}
	p, lerr := s.loadProposal(ctx, id)
	if lerr != nil {
		return MsigProposalView{}, lerr
	}
	return s.proposalView(ctx, p, false)
}

package webapp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/stellar/go-stellar-sdk/strkey"
)

const msigInviteTTL = 7 * 24 * time.Hour

// MsigOwner is the spec's Owner.
type MsigOwner struct {
	SignerKey    string        `json:"signerKey"`
	Signer       MsigSignerRef `json:"signer"`
	CredentialID string        `json:"credentialId,omitempty"`
	Label        *string       `json:"label"`
}

// MsigWallet is the spec's Wallet.
type MsigWallet struct {
	Address       string      `json:"address"`
	Network       string      `json:"network"`
	Name          *string     `json:"name"`
	Nickname      *string     `json:"nickname"`
	Threshold     *int        `json:"threshold"`
	Owners        []MsigOwner `json:"owners"`
	DefaultRuleID uint32      `json:"defaultRuleId"`
	MySignerKeys  []string    `json:"mySignerKeys"`
	PendingForMe  int         `json:"pendingForMe"`
	IndexedLedger int64       `json:"indexedLedger"`
	CreatedAt     *int64      `json:"createdAt"`
}

// MsigInviteView is one invite as the creator or an owner sees it.
type MsigInviteView struct {
	ID        string  `json:"id"`
	Label     *string `json:"label"`
	Status    string  `json:"status"`
	ExpiresAt int64   `json:"expiresAt"`
	// Owner invites: the key the invited person proved, ready for add_signer.
	NewOwner *MsigOwner `json:"newOwner,omitempty"`
}

func strPtr(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	v := ns.String
	return &v
}

func ownerView(signerKey, credentialID string, labels map[string]string) MsigOwner {
	ref, err := signerRefFromKey(signerKey)
	if err != nil {
		ref = MsigSignerRef{Kind: OwnerKindUnsupported}
	}
	if credentialID == "" && ref.Kind == OwnerKindWebauthn {
		credentialID = webauthnCredentialID(ref.KeyDataHex)
	}
	o := MsigOwner{SignerKey: signerKey, Signer: ref, CredentialID: credentialID}
	if l, ok := labels[signerKey]; ok {
		o.Label = &l
	}
	return o
}

func (s *MsigService) ownerLabels(ctx context.Context, address string) (map[string]string, error) {
	rows, err := s.q.MsigListOwnerLabels(ctx, address)
	if err != nil {
		return nil, fmt.Errorf("list owner labels: %w", err)
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[r.SignerKey] = r.Label
	}
	return out, nil
}

// expandKeys adds the other form of each ed25519/delegated key, so a phrase
// key finds wallets that hold it either way (spec §5.3).
func expandKeys(keys []string) []string {
	out := append([]string{}, keys...)
	for _, k := range keys {
		switch {
		case strings.HasPrefix(k, OwnerKindEd25519+":"):
			raw, err := hex.DecodeString(strings.TrimPrefix(k, OwnerKindEd25519+":"))
			if err == nil {
				if g, err := strkey.Encode(strkey.VersionByteAccountID, raw); err == nil {
					out = append(out, OwnerKindDelegated+":"+g)
				}
			}
		case strings.HasPrefix(k, OwnerKindDelegated+":"):
			if pub, ok := ownerPublicKeyHex(k); ok {
				out = append(out, OwnerKindEd25519+":"+pub)
			}
		}
	}
	return out
}

// mineOf returns the keys in owners that any proved key names.
func mineOf(owners []string, proved []string) []string {
	var out []string
	for _, o := range owners {
		for _, p := range proved {
			if sameOwner(o, p) {
				out = append(out, o)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// pendingFor counts open proposals on address that none of keys has
// approved or rejected.
func (s *MsigService) pendingFor(ctx context.Context, address string, keys []string) (int, error) {
	if len(keys) == 0 {
		return 0, nil
	}
	props, err := s.q.MsigListProposals(ctx, db.MsigListProposalsParams{Addresses: address, RowLimit: 100})
	if err != nil {
		return 0, fmt.Errorf("list proposals: %w", err)
	}
	var open []string
	for _, p := range props {
		if p.Status == "pending" || p.Status == "ready" {
			open = append(open, p.ID.String())
		}
	}
	if len(open) == 0 {
		return 0, nil
	}
	ids := strings.Join(open, ",")
	approvals, err := s.q.MsigListApprovalsForProposals(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("list approvals: %w", err)
	}
	rejections, err := s.q.MsigListRejectionsForProposals(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("list rejections: %w", err)
	}
	acted := map[string]bool{}
	for _, a := range approvals {
		if a.ApprovedAt.Valid && containsStr(keys, a.SignerKey) {
			acted[a.ProposalID.String()] = true
		}
	}
	for _, r := range rejections {
		if containsStr(keys, r.SignerKey) {
			acted[r.ProposalID.String()] = true
		}
	}
	return len(open) - len(acted), nil
}

// walletFromChain builds a Wallet from a fresh chain read.
func (s *MsigService) walletFromChain(ctx context.Context, cfg MultisigChainConfig, mine []string) (MsigWallet, error) {
	labels, err := s.ownerLabels(ctx, cfg.Address)
	if err != nil {
		return MsigWallet{}, err
	}
	owners := make([]MsigOwner, len(cfg.Owners))
	for i, o := range cfg.Owners {
		owners[i] = ownerView(o.SignerKey, o.CredentialID, labels)
	}
	t := int(cfg.Threshold)
	w := MsigWallet{
		Address: cfg.Address, Network: s.network, Threshold: &t, Owners: owners, DefaultRuleID: cfg.RuleID,
		MySignerKeys: mine, IndexedLedger: int64(cfg.LatestLedger),
	}
	if err := s.addStoredFields(ctx, &w, mine); err != nil {
		return MsigWallet{}, err
	}
	return w, nil
}

func (s *MsigService) addStoredFields(ctx context.Context, w *MsigWallet, mine []string) error {
	row, err := s.q.MsigGetWallet(ctx, w.Address)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return fmt.Errorf("get wallet: %w", err)
	default:
		w.Name = strPtr(row.Name)
		if row.CreatedAt.Valid {
			v := row.CreatedAt.Int64
			w.CreatedAt = &v
		}
	}
	if len(mine) > 0 {
		nick, err := s.q.MsigNicknameFor(ctx, db.MsigNicknameForParams{Address: w.Address, SignerKeys: strings.Join(mine, ",")})
		if err == nil {
			w.Nickname = &nick
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("get nickname: %w", err)
		}
	}
	pending, err := s.pendingFor(ctx, w.Address, mine)
	if err != nil {
		return err
	}
	w.PendingForMe = pending
	return nil
}

// ListWallets returns the indexed multisig wallets any proved key owns.
// Being listed is not proof of ownership: apps check each one on chain.
func (s *MsigService) ListWallets(ctx context.Context, sess MsigSession) ([]MsigWallet, error) {
	proved, err := s.provedKeys(ctx, sess)
	if err != nil {
		return nil, err
	}
	if len(proved) == 0 {
		return nil, errMsigNotProved
	}
	addrs, err := s.q.MsigWalletAddressesForSignerKeys(ctx, strings.Join(expandKeys(proved), ","))
	if err != nil {
		return nil, fmt.Errorf("find wallets: %w", err)
	}
	if len(addrs) == 0 {
		return []MsigWallet{}, nil
	}
	joined := strings.Join(addrs, ",")
	rows, err := s.q.MsigListWallets(ctx, joined)
	if err != nil {
		return nil, fmt.Errorf("list wallets: %w", err)
	}
	signers, err := s.q.MsigDefaultSignersForWallets(ctx, joined)
	if err != nil {
		return nil, fmt.Errorf("list wallet signers: %w", err)
	}
	byAddr := map[string][]db.MsigDefaultSignersForWalletsRow{}
	for _, sg := range signers {
		byAddr[sg.SmartAccountAddress] = append(byAddr[sg.SmartAccountAddress], sg)
	}
	out := make([]MsigWallet, 0, len(rows))
	for _, row := range rows {
		labels, err := s.ownerLabels(ctx, row.Address)
		if err != nil {
			return nil, err
		}
		var keys []string
		var owners []MsigOwner
		for _, sg := range byAddr[row.Address] {
			keys = append(keys, sg.SignerKey)
			owners = append(owners, ownerView(sg.SignerKey, sg.CredentialID.String, labels))
		}
		w := MsigWallet{Address: row.Address, Network: s.network, Owners: owners, IndexedLedger: row.IndexedLedger, MySignerKeys: mineOf(keys, proved)}
		if row.Threshold.Valid {
			t := int(row.Threshold.Int32)
			w.Threshold = &t
		}
		if row.DefaultRuleID.Valid {
			w.DefaultRuleID = uint32(row.DefaultRuleID.Int64) //nolint:gosec // rule ids are u32 on chain
		}
		if err := s.addStoredFields(ctx, &w, w.MySignerKeys); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out, nil
}

// GetWallet reads the wallet from chain for an owner.
func (s *MsigService) GetWallet(ctx context.Context, sess MsigSession, address string) (MsigWallet, error) {
	cfg, mine, err := s.requireOwner(ctx, sess, address)
	if err != nil {
		return MsigWallet{}, err
	}
	return s.walletFromChain(ctx, cfg, mine)
}

// ImportWallet adds a wallet found by address: the server reads the chain
// and indexes it, ignoring anything the caller says about its owners.
func (s *MsigService) ImportWallet(ctx context.Context, sess MsigSession, address string) (MsigWallet, error) {
	if !strkey.IsValidContractAddress(address) {
		return MsigWallet{}, msigBadRequest("address is not a contract address")
	}
	s.forgetChain(address)
	cfg, mine, err := s.requireOwner(ctx, sess, address)
	if err != nil {
		return MsigWallet{}, err
	}
	if _, err := s.indexer.IndexAccount(ctx, address); err != nil {
		return MsigWallet{}, errMsigChainUnavailable
	}
	return s.walletFromChain(ctx, cfg, mine)
}

// PatchWallet sets the shared name, the caller's own nickname, or owner
// labels. Labels are accepted only for current owners.
func (s *MsigService) PatchWallet(ctx context.Context, sess MsigSession, address string, name, nickname *string, ownerLabels map[string]string) (MsigWallet, error) {
	cfg, mine, err := s.requireOwner(ctx, sess, address)
	if err != nil {
		return MsigWallet{}, err
	}
	now := s.nowMs()
	if name != nil {
		n := strings.TrimSpace(*name)
		if len(n) > 64 {
			return MsigWallet{}, msigBadRequest("name is too long")
		}
		if err := s.q.MsigRecordDeployedWallet(ctx, db.MsigRecordDeployedWalletParams{Address: address, UpdatedAt: now}); err != nil {
			return MsigWallet{}, fmt.Errorf("ensure wallet row: %w", err)
		}
		if err := s.q.MsigSetWalletName(ctx, db.MsigSetWalletNameParams{Address: address, Name: sql.NullString{String: n, Valid: n != ""}, UpdatedAt: now}); err != nil {
			return MsigWallet{}, fmt.Errorf("set name: %w", err)
		}
	}
	if nickname != nil {
		n := strings.TrimSpace(*nickname)
		if len(n) > 64 {
			return MsigWallet{}, msigBadRequest("nickname is too long")
		}
		if err := s.q.MsigUpsertNickname(ctx, db.MsigUpsertNicknameParams{Address: address, SignerKey: mine[0], Nickname: n}); err != nil {
			return MsigWallet{}, fmt.Errorf("set nickname: %w", err)
		}
	}
	for key, label := range ownerLabels {
		o, ok := cfg.Owner(key)
		if !ok {
			return MsigWallet{}, msigBadRequest("%s is not an owner", shortKey(key))
		}
		l := strings.TrimSpace(label)
		if len(l) > 64 {
			return MsigWallet{}, msigBadRequest("label is too long")
		}
		if err := s.q.MsigUpsertOwnerLabel(ctx, db.MsigUpsertOwnerLabelParams{Address: address, SignerKey: o.SignerKey, Label: l}); err != nil {
			return MsigWallet{}, fmt.Errorf("set label: %w", err)
		}
	}
	return s.walletFromChain(ctx, cfg, mine)
}

// shortKey is a signer key safe to show in a message or a log.
func shortKey(key string) string {
	if len(key) <= 20 {
		return key
	}
	return key[:16] + "…"
}

// ── invite tokens ──────────────────────────────────────────────────────────

func newInviteToken() (token, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("generate invite token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, inviteTokenHash(token), nil
}

func inviteTokenHash(token string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(h[:])
}

func (s *MsigService) inviteView(inv db.MsigInvite) MsigInviteView {
	status := inv.Status
	if status == "open" && inv.ExpiresAt <= s.nowMs() {
		status = "expired"
	}
	v := MsigInviteView{ID: inv.ID.String(), Label: strPtr(inv.Label), Status: status, ExpiresAt: inv.ExpiresAt}
	if inv.Type == "owner" && inv.UsedBySignerKey.Valid {
		o := ownerView(inv.UsedBySignerKey.String, "", map[string]string{})
		o.Label = strPtr(inv.Label)
		v.NewOwner = &o
	}
	return v
}

func cleanLabel(label *string) (sql.NullString, error) {
	if label == nil {
		return sql.NullString{}, nil
	}
	l := strings.TrimSpace(*label)
	if len(l) > 64 {
		return sql.NullString{}, msigBadRequest("label is too long")
	}
	return sql.NullString{String: l, Valid: l != ""}, nil
}

// CreateOwnerInvite invites a new owner to a deployed wallet (spec §12).
func (s *MsigService) CreateOwnerInvite(ctx context.Context, sess MsigSession, address string, label *string) (MsigInviteView, string, error) {
	_, mine, err := s.requireOwner(ctx, sess, address)
	if err != nil {
		return MsigInviteView{}, "", err
	}
	l, err := cleanLabel(label)
	if err != nil {
		return MsigInviteView{}, "", err
	}
	token, hash, err := newInviteToken()
	if err != nil {
		return MsigInviteView{}, "", err
	}
	now := s.now()
	inv := db.MsigInvite{
		ID: uuid.New(), Type: "owner", WalletAddress: sql.NullString{String: address, Valid: true}, TokenHash: hash,
		Label: l, InvitedBy: mine[0], Status: "open", ExpiresAt: now.Add(msigInviteTTL).UnixMilli(), CreatedAt: now.UnixMilli(),
	}
	if err := s.q.MsigInsertInvite(ctx, db.MsigInsertInviteParams{
		ID: inv.ID, Type: inv.Type, WalletAddress: inv.WalletAddress, TokenHash: hash, Label: l,
		InvitedBy: inv.InvitedBy, ExpiresAt: inv.ExpiresAt, CreatedAt: inv.CreatedAt,
	}); err != nil {
		return MsigInviteView{}, "", fmt.Errorf("create invite: %w", err)
	}
	return s.inviteView(inv), token, nil
}

// ListOwnerInvites lists a wallet's owner invites, with any proved new owner.
func (s *MsigService) ListOwnerInvites(ctx context.Context, sess MsigSession, address string) ([]MsigInviteView, error) {
	if _, _, err := s.requireOwner(ctx, sess, address); err != nil {
		return nil, err
	}
	rows, err := s.q.MsigListWalletInvites(ctx, sql.NullString{String: address, Valid: true})
	if err != nil {
		return nil, fmt.Errorf("list invites: %w", err)
	}
	out := make([]MsigInviteView, len(rows))
	for i, r := range rows {
		out[i] = s.inviteView(r)
	}
	return out, nil
}

// RevokeOwnerInvite revokes an open owner invite.
func (s *MsigService) RevokeOwnerInvite(ctx context.Context, sess MsigSession, address, inviteID string) error {
	if _, _, err := s.requireOwner(ctx, sess, address); err != nil {
		return err
	}
	id, err := uuid.Parse(inviteID)
	if err != nil {
		return errMsigNotFound
	}
	n, err := s.q.MsigRevokeWalletInvite(ctx, db.MsigRevokeWalletInviteParams{ID: id, WalletAddress: sql.NullString{String: address, Valid: true}})
	if err != nil {
		return fmt.Errorf("revoke invite: %w", err)
	}
	if n == 0 {
		return errMsigNotFound
	}
	return nil
}

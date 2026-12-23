package webapp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	db "github.com/latch/backend/internal/db/generated"
	"github.com/stellar/go-stellar-sdk/xdr"
)

const (
	msigDraftTTL = 7 * 24 * time.Hour
	// A deploy left "deploying" this long without a wallet on chain is
	// returned to "locked" so it can be tried again.
	msigDeployStaleAfter = 10 * time.Minute
)

var (
	errMsigDraftNotEditable = msigErr(http.StatusConflict, "draft_not_editable", "this draft can't be changed now; reload it")
	errMsigConfigChanged    = msigErr(http.StatusConflict, "config_changed", "the owners or threshold changed; reload and review again")
	errMsigDuplicateOwner   = msigErr(http.StatusBadRequest, "duplicate_owner", "this key is already an owner")
)

// MsigDraftView is the spec's Draft.
type MsigDraftView struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Network          string           `json:"network"`
	Status           string           `json:"status"`
	CreatorSignerKey string           `json:"creatorSignerKey"`
	Threshold        *int             `json:"threshold"`
	Owners           []MsigOwner      `json:"owners"`
	Invites          []MsigInviteView `json:"invites"`
	SaltHex          *string          `json:"saltHex"`
	ConfigHash       *string          `json:"configHash"`
	PredictedAddress *string          `json:"predictedAddress"`
	Address          *string          `json:"address"`
	DeployError      *string          `json:"deployError"`
	ExpiresAt        int64            `json:"expiresAt"`
}

// MsigJoinPreview is what an invited person sees before joining.
type MsigJoinPreview struct {
	InviteID   string  `json:"inviteId"`
	Type       string  `json:"type"`
	WalletName *string `json:"walletName"`
	Network    string  `json:"network"`
	InvitedBy  *string `json:"invitedBy"`
	OwnerCount int     `json:"ownerCount"`
	ExpiresAt  int64   `json:"expiresAt"`
}

// MsigJoinResult is returned by Join.
type MsigJoinResult struct {
	Type          string         `json:"type"`
	Draft         *MsigDraftView `json:"draft,omitempty"`
	WalletAddress *string        `json:"walletAddress,omitempty"`
}

// configHash is spec §7's commitment to a locked draft.
func configHash(network string, threshold int, saltHex string, signerKeys []string) string {
	keys := append([]string{}, signerKeys...)
	sort.Strings(keys)
	h := sha256.Sum256([]byte("latch-multisig-config:v1\n" + network + "\n" + strconv.Itoa(threshold) + "\n" + saltHex + "\n" + strings.Join(keys, ",")))
	return hex.EncodeToString(h[:])
}

// hasDuplicateOwner reports whether keys name the same owner twice.
func hasDuplicateOwner(keys []string) bool {
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			if sameOwner(keys[i], keys[j]) {
				return true
			}
		}
	}
	return false
}

func nullInt32Ptr(v sql.NullInt32) *int {
	if !v.Valid {
		return nil
	}
	i := int(v.Int32)
	return &i
}

func (s *MsigService) withTx(ctx context.Context, fn func(q *db.Queries) error) error {
	tx, err := s.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(s.q.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *MsigService) saveDraft(ctx context.Context, q *db.Queries, d db.MsigDraft) error {
	return q.MsigUpdateDraft(ctx, db.MsigUpdateDraftParams{
		ID: d.ID, Name: d.Name, Status: d.Status, Threshold: d.Threshold, SaltHex: d.SaltHex, ConfigHash: d.ConfigHash,
		PredictedAddress: d.PredictedAddress, Address: d.Address, DeployError: d.DeployError, UpdatedAt: s.nowMs(),
	})
}

// expireIfDue marks an unfinished draft expired after its seven days.
func (s *MsigService) expireIfDue(ctx context.Context, d db.MsigDraft) db.MsigDraft {
	if (d.Status == "collecting" || d.Status == "locked") && d.ExpiresAt <= s.nowMs() {
		d.Status = "expired"
		if err := s.saveDraft(ctx, s.q, d); err != nil {
			slog.Warn("expire multisig draft", "draftId", d.ID, "err", err)
		}
	}
	return d
}

func (s *MsigService) draftView(ctx context.Context, d db.MsigDraft) (MsigDraftView, error) {
	owners, err := s.q.MsigListDraftOwners(ctx, d.ID)
	if err != nil {
		return MsigDraftView{}, fmt.Errorf("list draft owners: %w", err)
	}
	invites, err := s.q.MsigListDraftInvites(ctx, uuid.NullUUID{UUID: d.ID, Valid: true})
	if err != nil {
		return MsigDraftView{}, fmt.Errorf("list draft invites: %w", err)
	}
	v := MsigDraftView{
		ID: d.ID.String(), Name: d.Name, Network: d.Network, Status: d.Status, CreatorSignerKey: d.CreatorSignerKey,
		Threshold: nullInt32Ptr(d.Threshold), SaltHex: strPtr(d.SaltHex), ConfigHash: strPtr(d.ConfigHash),
		PredictedAddress: strPtr(d.PredictedAddress), Address: strPtr(d.Address), DeployError: strPtr(d.DeployError),
		ExpiresAt: d.ExpiresAt, Owners: make([]MsigOwner, len(owners)), Invites: make([]MsigInviteView, len(invites)),
	}
	for i, o := range owners {
		v.Owners[i] = ownerView(o.SignerKey, "", map[string]string{})
		v.Owners[i].Label = strPtr(o.Label)
	}
	for i, inv := range invites {
		v.Invites[i] = s.inviteView(inv)
	}
	return v, nil
}

func draftOwnerKeys(owners []db.MsigDraftOwner) []string {
	keys := make([]string, len(owners))
	for i, o := range owners {
		keys[i] = o.SignerKey
	}
	return keys
}

// loadDraft returns a draft the session may see: one of its proved keys is
// an owner. Anything else is not_found.
func (s *MsigService) loadDraft(ctx context.Context, sess MsigSession, draftID string) (db.MsigDraft, []string, error) {
	id, err := uuid.Parse(draftID)
	if err != nil {
		return db.MsigDraft{}, nil, errMsigNotFound
	}
	d, err := s.q.MsigGetDraft(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return db.MsigDraft{}, nil, errMsigNotFound
	}
	if err != nil {
		return db.MsigDraft{}, nil, fmt.Errorf("get draft: %w", err)
	}
	proved, err := s.provedKeys(ctx, sess)
	if err != nil {
		return db.MsigDraft{}, nil, err
	}
	if len(proved) == 0 {
		return db.MsigDraft{}, nil, errMsigNotProved
	}
	owners, err := s.q.MsigListDraftOwners(ctx, d.ID)
	if err != nil {
		return db.MsigDraft{}, nil, fmt.Errorf("list draft owners: %w", err)
	}
	mine := mineOf(draftOwnerKeys(owners), proved)
	if len(mine) == 0 {
		return db.MsigDraft{}, nil, errMsigNotFound
	}
	return s.expireIfDue(ctx, d), mine, nil
}

func (s *MsigService) loadDraftAsCreator(ctx context.Context, sess MsigSession, draftID string) (db.MsigDraft, error) {
	d, mine, err := s.loadDraft(ctx, sess, draftID)
	if err != nil {
		return db.MsigDraft{}, err
	}
	if !containsStr(mine, d.CreatorSignerKey) {
		return db.MsigDraft{}, msigErr(http.StatusForbidden, "not_an_owner", "only the creator can do this")
	}
	return d, nil
}

// CreateDraft starts a wallet with the creator as its first owner.
func (s *MsigService) CreateDraft(ctx context.Context, sess MsigSession, name, creatorSignerKey string, creatorLabel *string) (MsigDraftView, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return MsigDraftView{}, msigBadRequest("name must be 1 to 64 characters")
	}
	if _, err := signerRefFromKey(creatorSignerKey); err != nil {
		return MsigDraftView{}, err
	}
	if err := s.requireProvedKey(ctx, sess, creatorSignerKey); err != nil {
		return MsigDraftView{}, err
	}
	label, err := cleanLabel(creatorLabel)
	if err != nil {
		return MsigDraftView{}, err
	}
	now := s.now()
	id := uuid.New()
	err = s.withTx(ctx, func(q *db.Queries) error {
		if err := q.MsigInsertDraft(ctx, db.MsigInsertDraftParams{
			ID: id, Name: name, Network: s.network, CreatorSignerKey: creatorSignerKey,
			CreatedAt: now.UnixMilli(), ExpiresAt: now.Add(msigDraftTTL).UnixMilli(),
		}); err != nil {
			return fmt.Errorf("create draft: %w", err)
		}
		return q.MsigInsertDraftOwner(ctx, db.MsigInsertDraftOwnerParams{DraftID: id, SignerKey: creatorSignerKey, Label: label, JoinedAt: now.UnixMilli()})
	})
	if err != nil {
		return MsigDraftView{}, err
	}
	d, err := s.q.MsigGetDraft(ctx, id)
	if err != nil {
		return MsigDraftView{}, fmt.Errorf("get draft: %w", err)
	}
	return s.draftView(ctx, d)
}

// ListDrafts lists drafts any proved key is an owner of.
func (s *MsigService) ListDrafts(ctx context.Context, sess MsigSession) ([]MsigDraftView, error) {
	proved, err := s.provedKeys(ctx, sess)
	if err != nil {
		return nil, err
	}
	if len(proved) == 0 {
		return nil, errMsigNotProved
	}
	rows, err := s.q.MsigListDraftsForSignerKeys(ctx, strings.Join(expandKeys(proved), ","))
	if err != nil {
		return nil, fmt.Errorf("list drafts: %w", err)
	}
	out := make([]MsigDraftView, 0, len(rows))
	for _, d := range rows {
		v, err := s.draftView(ctx, s.expireIfDue(ctx, d))
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// GetDraft returns one draft.
func (s *MsigService) GetDraft(ctx context.Context, sess MsigSession, draftID string) (MsigDraftView, error) {
	d, _, err := s.loadDraft(ctx, sess, draftID)
	if err != nil {
		return MsigDraftView{}, err
	}
	return s.draftView(ctx, d)
}

// PatchDraft renames a collecting draft or sets its threshold.
func (s *MsigService) PatchDraft(ctx context.Context, sess MsigSession, draftID string, name *string, threshold *int) (MsigDraftView, error) {
	d, err := s.loadDraftAsCreator(ctx, sess, draftID)
	if err != nil {
		return MsigDraftView{}, err
	}
	if d.Status != "collecting" {
		return MsigDraftView{}, errMsigDraftNotEditable
	}
	if name != nil {
		n := strings.TrimSpace(*name)
		if n == "" || len(n) > 64 {
			return MsigDraftView{}, msigBadRequest("name must be 1 to 64 characters")
		}
		d.Name = n
	}
	if threshold != nil {
		if *threshold < 1 || *threshold > msigMaxOwners {
			return MsigDraftView{}, msigBadRequest("threshold must be between 1 and %d", msigMaxOwners)
		}
		d.Threshold = sql.NullInt32{Int32: int32(*threshold), Valid: true} //nolint:gosec // bounded above
	}
	if err := s.saveDraft(ctx, s.q, d); err != nil {
		return MsigDraftView{}, fmt.Errorf("update draft: %w", err)
	}
	return s.draftView(ctx, d)
}

// CancelDraft cancels a draft that isn't deploying or deployed.
func (s *MsigService) CancelDraft(ctx context.Context, sess MsigSession, draftID string) (MsigDraftView, error) {
	d, err := s.loadDraftAsCreator(ctx, sess, draftID)
	if err != nil {
		return MsigDraftView{}, err
	}
	if d.Status != "collecting" && d.Status != "locked" {
		return MsigDraftView{}, errMsigDraftNotEditable
	}
	d.Status = "cancelled"
	err = s.withTx(ctx, func(q *db.Queries) error {
		if err := s.saveDraft(ctx, q, d); err != nil {
			return err
		}
		return q.MsigRevokeOpenDraftInvites(ctx, uuid.NullUUID{UUID: d.ID, Valid: true})
	})
	if err != nil {
		return MsigDraftView{}, fmt.Errorf("cancel draft: %w", err)
	}
	return s.draftView(ctx, d)
}

// RemoveDraftOwner removes an owner while collecting. The creator can remove
// others; anyone can remove themselves; the creator can't leave.
func (s *MsigService) RemoveDraftOwner(ctx context.Context, sess MsigSession, draftID, signerKey string) (MsigDraftView, error) {
	d, mine, err := s.loadDraft(ctx, sess, draftID)
	if err != nil {
		return MsigDraftView{}, err
	}
	if d.Status != "collecting" {
		return MsigDraftView{}, errMsigDraftNotEditable
	}
	if signerKey == d.CreatorSignerKey {
		return MsigDraftView{}, msigBadRequest("the creator can't be removed; cancel the draft instead")
	}
	if !containsStr(mine, d.CreatorSignerKey) && !containsStr(mine, signerKey) {
		return MsigDraftView{}, msigErr(http.StatusForbidden, "not_an_owner", "only the creator can remove other owners")
	}
	n, err := s.q.MsigDeleteDraftOwner(ctx, db.MsigDeleteDraftOwnerParams{DraftID: d.ID, SignerKey: signerKey})
	if err != nil {
		return MsigDraftView{}, fmt.Errorf("remove owner: %w", err)
	}
	if n == 0 {
		return MsigDraftView{}, errMsigNotFound
	}
	return s.draftView(ctx, d)
}

// CreateDraftInvite makes a one-use invite. The token is returned only here.
func (s *MsigService) CreateDraftInvite(ctx context.Context, sess MsigSession, draftID string, label *string) (MsigInviteView, string, error) {
	d, err := s.loadDraftAsCreator(ctx, sess, draftID)
	if err != nil {
		return MsigInviteView{}, "", err
	}
	if d.Status != "collecting" {
		return MsigInviteView{}, "", errMsigDraftNotEditable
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
	expires := now.Add(msigInviteTTL).UnixMilli()
	if expires > d.ExpiresAt {
		expires = d.ExpiresAt
	}
	inv := db.MsigInvite{
		ID: uuid.New(), Type: "draft", DraftID: uuid.NullUUID{UUID: d.ID, Valid: true}, TokenHash: hash, Label: l,
		InvitedBy: d.CreatorSignerKey, Status: "open", ExpiresAt: expires, CreatedAt: now.UnixMilli(),
	}
	if err := s.q.MsigInsertInvite(ctx, db.MsigInsertInviteParams{
		ID: inv.ID, Type: inv.Type, DraftID: inv.DraftID, TokenHash: hash, Label: l,
		InvitedBy: inv.InvitedBy, ExpiresAt: inv.ExpiresAt, CreatedAt: inv.CreatedAt,
	}); err != nil {
		return MsigInviteView{}, "", fmt.Errorf("create invite: %w", err)
	}
	return s.inviteView(inv), token, nil
}

// RevokeDraftInvite revokes an open invite.
func (s *MsigService) RevokeDraftInvite(ctx context.Context, sess MsigSession, draftID, inviteID string) (MsigDraftView, error) {
	d, err := s.loadDraftAsCreator(ctx, sess, draftID)
	if err != nil {
		return MsigDraftView{}, err
	}
	id, err := uuid.Parse(inviteID)
	if err != nil {
		return MsigDraftView{}, errMsigNotFound
	}
	n, err := s.q.MsigRevokeDraftInvite(ctx, db.MsigRevokeDraftInviteParams{ID: id, DraftID: uuid.NullUUID{UUID: d.ID, Valid: true}})
	if err != nil {
		return MsigDraftView{}, fmt.Errorf("revoke invite: %w", err)
	}
	if n == 0 {
		return MsigDraftView{}, errMsigNotFound
	}
	return s.draftView(ctx, d)
}

// LockDraft freezes the owners, threshold and salt (spec §7 step 5).
func (s *MsigService) LockDraft(ctx context.Context, sess MsigSession, draftID string, threshold int, signerKeys []string) (MsigDraftView, error) {
	d, err := s.loadDraftAsCreator(ctx, sess, draftID)
	if err != nil {
		return MsigDraftView{}, err
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return MsigDraftView{}, fmt.Errorf("generate salt: %w", err)
	}
	err = s.withTx(ctx, func(q *db.Queries) error {
		d, err = q.MsigGetDraftForUpdate(ctx, d.ID)
		if err != nil {
			return fmt.Errorf("lock draft row: %w", err)
		}
		if d.Status != "collecting" {
			return errMsigDraftNotEditable
		}
		owners, err := q.MsigListDraftOwners(ctx, d.ID)
		if err != nil {
			return fmt.Errorf("list owners: %w", err)
		}
		have := draftOwnerKeys(owners)
		want := append([]string{}, signerKeys...)
		sort.Strings(have)
		sort.Strings(want)
		if strings.Join(have, ",") != strings.Join(want, ",") {
			return errMsigConfigChanged
		}
		if hasDuplicateOwner(have) {
			return errMsigDuplicateOwner
		}
		if len(have) < minAccountSigners || len(have) > msigMaxOwners {
			return msigBadRequest("a wallet needs %d to %d owners", minAccountSigners, msigMaxOwners)
		}
		if threshold < 1 || threshold > len(have) {
			return msigBadRequest("threshold must be between 1 and %d", len(have))
		}
		saltHex := hex.EncodeToString(salt)
		d.Status = "locked"
		d.Threshold = sql.NullInt32{Int32: int32(threshold), Valid: true} //nolint:gosec // bounded above
		d.SaltHex = sql.NullString{String: saltHex, Valid: true}
		d.ConfigHash = sql.NullString{String: configHash(d.Network, threshold, saltHex, have), Valid: true}
		d.DeployError = sql.NullString{}
		if err := s.saveDraft(ctx, q, d); err != nil {
			return err
		}
		return q.MsigRevokeOpenDraftInvites(ctx, uuid.NullUUID{UUID: d.ID, Valid: true})
	})
	if err != nil {
		return MsigDraftView{}, err
	}
	return s.draftView(ctx, d)
}

// UnlockDraft reopens a locked draft. Its configHash stops being valid.
func (s *MsigService) UnlockDraft(ctx context.Context, sess MsigSession, draftID string) (MsigDraftView, error) {
	d, err := s.loadDraftAsCreator(ctx, sess, draftID)
	if err != nil {
		return MsigDraftView{}, err
	}
	err = s.withTx(ctx, func(q *db.Queries) error {
		d, err = q.MsigGetDraftForUpdate(ctx, d.ID)
		if err != nil {
			return fmt.Errorf("lock draft row: %w", err)
		}
		if d.Status != "locked" {
			return errMsigDraftNotEditable
		}
		d.Status = "collecting"
		d.SaltHex, d.ConfigHash, d.PredictedAddress = sql.NullString{}, sql.NullString{}, sql.NullString{}
		return s.saveDraft(ctx, q, d)
	})
	if err != nil {
		return MsigDraftView{}, err
	}
	return s.draftView(ctx, d)
}

// factorySigners orders owners by signer key, as deployment requires (§5.3).
func factorySigners(keys []string) ([]MultisigSignerInit, error) {
	sorted := append([]string{}, keys...)
	sort.Strings(sorted)
	out := make([]MultisigSignerInit, len(sorted))
	for i, k := range sorted {
		ref, err := signerRefFromKey(k)
		if err != nil {
			return nil, err
		}
		switch ref.Kind {
		case OwnerKindWebauthn:
			out[i] = MultisigSignerInit{Type: "webauthn", KeyDataHex: ref.KeyDataHex}
		case OwnerKindEd25519:
			out[i] = MultisigSignerInit{Type: "ed25519", KeyDataHex: ref.PublicKeyHex}
		case OwnerKindDelegated:
			out[i] = MultisigSignerInit{Type: "delegated", GAddress: ref.GAddress}
		}
	}
	return out, nil
}

// DeployDraft deploys a locked draft. The creator sends the configHash they
// reviewed and a deploy proof. Repeating it is safe.
func (s *MsigService) DeployDraft(ctx context.Context, sess MsigSession, draftID, reviewedHash string, signer MsigSignerRef, proof MsigProof) (MsigDraftView, error) {
	d, err := s.loadDraftAsCreator(ctx, sess, draftID)
	if err != nil {
		return MsigDraftView{}, err
	}
	if d.Status == "deployed" {
		return s.draftView(ctx, d)
	}
	key, _, err := s.checkProof(ctx, sess, signer, proof, "deploy", d.ID.String())
	if err != nil {
		return MsigDraftView{}, err
	}
	if !sameOwner(key, d.CreatorSignerKey) {
		return MsigDraftView{}, errMsigInvalidProof
	}

	var owners []string
	err = s.withTx(ctx, func(q *db.Queries) error {
		d, err = q.MsigGetDraftForUpdate(ctx, d.ID)
		if err != nil {
			return fmt.Errorf("lock draft row: %w", err)
		}
		if d.Status != "locked" && d.Status != "deploying" {
			return errMsigDraftNotEditable
		}
		if !d.ConfigHash.Valid || !strings.EqualFold(d.ConfigHash.String, reviewedHash) {
			return errMsigConfigChanged
		}
		rows, err := q.MsigListDraftOwners(ctx, d.ID)
		if err != nil {
			return fmt.Errorf("list owners: %w", err)
		}
		owners = draftOwnerKeys(rows)
		// The stored hash must still describe the stored owners.
		if configHash(d.Network, int(d.Threshold.Int32), d.SaltHex.String, owners) != d.ConfigHash.String {
			return errMsigConfigChanged
		}
		params, err := s.draftParams(d, owners)
		if err != nil {
			return err
		}
		predicted, err := s.factory.PredictAddress(ctx, params)
		if err != nil {
			return fmt.Errorf("predict address: %w", err)
		}
		// Saved before submitting, so a crash mid-deploy is recoverable.
		d.Status = "deploying"
		d.PredictedAddress = sql.NullString{String: predicted, Valid: true}
		return s.saveDraft(ctx, q, d)
	})
	if err != nil {
		return MsigDraftView{}, err
	}

	params, err := s.draftParams(d, owners)
	if err != nil {
		return MsigDraftView{}, err
	}
	address, _, err := s.factory.Deploy(ctx, params, d.PredictedAddress.String)
	if err != nil {
		// Left "deploying": a retry deploys idempotently, and the background
		// check finishes or reopens it.
		slog.Error("multisig v2 deploy failed", "draftId", d.ID, "err", err)
		return MsigDraftView{}, fmt.Errorf("deploy wallet: %w", err)
	}
	return s.finishDeploy(ctx, d, owners, address)
}

func (s *MsigService) draftParams(d db.MsigDraft, owners []string) (xdr.ScVal, error) {
	signers, err := factorySigners(owners)
	if err != nil {
		return xdr.ScVal{}, err
	}
	salt, err := hexDecodeSalt(d.SaltHex.String)
	if err != nil {
		return xdr.ScVal{}, err
	}
	return buildMultisigAccountInitParams(uint32(d.Threshold.Int32), salt, signers) //nolint:gosec // bounded at lock
}

// finishDeploy records the wallet once it exists on chain, comparing the
// chain's owners and threshold with what was locked.
func (s *MsigService) finishDeploy(ctx context.Context, d db.MsigDraft, owners []string, address string) (MsigDraftView, error) {
	cfg, err := s.readChain(ctx, address, true)
	if err != nil {
		return MsigDraftView{}, err
	}
	want := append([]string{}, owners...)
	sort.Strings(want)
	if strings.Join(cfg.SignerKeys(), ",") != strings.Join(want, ",") || int(cfg.Threshold) != int(d.Threshold.Int32) {
		// Should never happen; the team must look at it.
		slog.Error("ALERT multisig v2 deployed wallet differs from its locked draft",
			"draftId", d.ID, "smartAccountAddress", address, "chainThreshold", cfg.Threshold, "draftThreshold", d.Threshold.Int32)
		d.DeployError = sql.NullString{String: "the deployed wallet differs from the locked draft", Valid: true}
	}
	now := s.nowMs()
	if err := s.q.MsigRecordDeployedWallet(ctx, db.MsigRecordDeployedWalletParams{
		Address: address, Name: sql.NullString{String: d.Name, Valid: true}, SaltHex: d.SaltHex,
		CreatedAt: sql.NullInt64{Int64: now, Valid: true}, UpdatedAt: now,
	}); err != nil {
		return MsigDraftView{}, fmt.Errorf("record wallet: %w", err)
	}
	rows, err := s.q.MsigListDraftOwners(ctx, d.ID)
	if err == nil {
		for _, o := range rows {
			if o.Label.Valid && o.Label.String != "" {
				_ = s.q.MsigUpsertOwnerLabel(ctx, db.MsigUpsertOwnerLabelParams{Address: address, SignerKey: o.SignerKey, Label: o.Label.String})
			}
		}
	}
	if _, err := s.indexer.IndexAccount(ctx, address); err != nil {
		slog.Warn("index deployed multisig wallet", "smartAccountAddress", address, "err", err)
	}
	d.Status = "deployed"
	d.Address = sql.NullString{String: address, Valid: true}
	if err := s.saveDraft(ctx, s.q, d); err != nil {
		return MsigDraftView{}, fmt.Errorf("mark deployed: %w", err)
	}
	return s.draftView(ctx, d)
}

// ReconcileDeployingDrafts finishes deploys that stopped midway: a wallet
// found on chain is recorded; one that never appeared goes back to locked.
func (s *MsigService) ReconcileDeployingDrafts(ctx context.Context) (int, error) {
	rows, err := s.q.MsigListDeployingDrafts(ctx)
	if err != nil {
		return 0, fmt.Errorf("list deploying drafts: %w", err)
	}
	done := 0
	for _, d := range rows {
		if !d.PredictedAddress.Valid {
			continue
		}
		owners, err := s.q.MsigListDraftOwners(ctx, d.ID)
		if err != nil {
			continue
		}
		if _, err := s.readChain(ctx, d.PredictedAddress.String, true); err == nil {
			if _, err := s.finishDeploy(ctx, d, draftOwnerKeys(owners), d.PredictedAddress.String); err == nil {
				done++
			}
			continue
		}
		if s.now().Sub(time.UnixMilli(d.UpdatedAt)) > msigDeployStaleAfter {
			d.Status = "locked"
			d.DeployError = sql.NullString{String: "the deploy did not complete; try again", Valid: true}
			_ = s.saveDraft(ctx, s.q, d)
		}
	}
	return done, nil
}

// ── join (spec §7, §12) ────────────────────────────────────────────────────

func (s *MsigService) openInvite(ctx context.Context, token string) (db.MsigInvite, error) {
	inv, err := s.q.MsigGetInviteByTokenHash(ctx, inviteTokenHash(token))
	if errors.Is(err, sql.ErrNoRows) {
		return db.MsigInvite{}, errMsigInviteGone
	}
	if err != nil {
		return db.MsigInvite{}, fmt.Errorf("get invite: %w", err)
	}
	if inv.Status != "open" || inv.ExpiresAt <= s.nowMs() {
		return db.MsigInvite{}, errMsigInviteGone
	}
	return inv, nil
}

// JoinPreview describes an invite without showing any key material.
func (s *MsigService) JoinPreview(ctx context.Context, token string) (MsigJoinPreview, error) {
	inv, err := s.openInvite(ctx, token)
	if err != nil {
		return MsigJoinPreview{}, err
	}
	p := MsigJoinPreview{InviteID: inv.ID.String(), Type: inv.Type, Network: s.network, ExpiresAt: inv.ExpiresAt}
	if inv.Type == "draft" {
		d, err := s.q.MsigGetDraft(ctx, inv.DraftID.UUID)
		if err != nil {
			return MsigJoinPreview{}, fmt.Errorf("get draft: %w", err)
		}
		if d = s.expireIfDue(ctx, d); d.Status != "collecting" {
			return MsigJoinPreview{}, errMsigInviteGone
		}
		owners, err := s.q.MsigListDraftOwners(ctx, d.ID)
		if err != nil {
			return MsigJoinPreview{}, fmt.Errorf("list owners: %w", err)
		}
		name := d.Name
		p.WalletName, p.Network, p.OwnerCount = &name, d.Network, len(owners)
		for _, o := range owners {
			if o.SignerKey == inv.InvitedBy {
				p.InvitedBy = strPtr(o.Label)
			}
		}
		return p, nil
	}
	cfg, err := s.readChain(ctx, inv.WalletAddress.String, false)
	if err != nil {
		return MsigJoinPreview{}, err
	}
	p.OwnerCount = len(cfg.Owners)
	if w, err := s.q.MsigGetWallet(ctx, inv.WalletAddress.String); err == nil {
		p.WalletName = strPtr(w.Name)
	}
	if labels, err := s.ownerLabels(ctx, inv.WalletAddress.String); err == nil {
		if l, ok := labels[inv.InvitedBy]; ok {
			p.InvitedBy = &l
		}
	}
	return p, nil
}

// Join uses an invite with a proved key. The invite is used and the owner
// added in one transaction, so an invite works once.
func (s *MsigService) Join(ctx context.Context, sess MsigSession, token string, signer MsigSignerRef, label *string, proof MsigProof) (MsigJoinResult, error) {
	inv, err := s.openInvite(ctx, token)
	if err != nil {
		return MsigJoinResult{}, err
	}
	l, err := cleanLabel(label)
	if err != nil {
		return MsigJoinResult{}, err
	}
	key, _, err := s.checkProof(ctx, sess, signer, proof, "join", inv.ID.String())
	if err != nil {
		return MsigJoinResult{}, err
	}

	var draft db.MsigDraft
	if inv.Type == "owner" {
		cfg, err := s.readChain(ctx, inv.WalletAddress.String, true)
		if err != nil {
			return MsigJoinResult{}, err
		}
		if _, ok := cfg.Owner(key); ok {
			return MsigJoinResult{}, errMsigDuplicateOwner
		}
	}
	err = s.withTx(ctx, func(q *db.Queries) error {
		if _, err := q.MsigUseInvite(ctx, db.MsigUseInviteParams{ID: inv.ID, SignerKey: key, Now: s.nowMs()}); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return errMsigInviteGone
			}
			return fmt.Errorf("use invite: %w", err)
		}
		if inv.Type == "owner" {
			// The inviter's label on the invite names the new owner.
			return nil
		}
		draft, err = q.MsigGetDraftForUpdate(ctx, inv.DraftID.UUID)
		if err != nil {
			return fmt.Errorf("lock draft row: %w", err)
		}
		if draft.Status != "collecting" || draft.ExpiresAt <= s.nowMs() {
			return errMsigInviteGone
		}
		owners, err := q.MsigListDraftOwners(ctx, draft.ID)
		if err != nil {
			return fmt.Errorf("list owners: %w", err)
		}
		if hasDuplicateOwner(append(draftOwnerKeys(owners), key)) {
			return errMsigDuplicateOwner
		}
		if len(owners) >= msigMaxOwners {
			return msigBadRequest("this wallet already has %d owners", msigMaxOwners)
		}
		return q.MsigInsertDraftOwner(ctx, db.MsigInsertDraftOwnerParams{DraftID: draft.ID, SignerKey: key, Label: l, JoinedAt: s.nowMs()})
	})
	if err != nil {
		return MsigJoinResult{}, err
	}
	// The join proof proved the key for this session too, so the joiner can
	// see the draft without proving it again.
	if _, err := s.recordProved(ctx, sess, key); err != nil {
		return MsigJoinResult{}, err
	}
	if inv.Type == "owner" {
		addr := inv.WalletAddress.String
		return MsigJoinResult{Type: "owner", WalletAddress: &addr}, nil
	}
	v, err := s.draftView(ctx, draft)
	if err != nil {
		return MsigJoinResult{}, err
	}
	return MsigJoinResult{Type: "draft", Draft: &v}, nil
}

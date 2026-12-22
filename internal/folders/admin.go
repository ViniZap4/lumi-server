package folders

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// The admin listener's rule writes (docs/SPEC-ENTERPRISE.md §8.2, §8.9,
// §15.1): PUT/DELETE /admin/v1/vaults/{id}/folders[/{rule}] and POST
// /admin/v1/vaults/{id}/folders/{rule}/managers. They run the same
// allow-list checks as the public routes (parseACL: groups, org_required,
// remote subjects, the anti lock-out), the same store, re-keys, audit and
// notifications. What differs is the actor: a server admin is not a book
// member and is on no allow-list, so instead of the caller's folder level
// the admin path refuses what would reveal paths it cannot see or give
// access past the folder's managers: it creates rules, deletes them, and
// adds a manager only after every manager left; it never replaces an
// allow-list. The book-kind gate (group and org books only; personal
// books are metadata, §7.1) and the person gate (an lps_ session for a
// delete or a manager, §15.1) are the admin handler's.

// AdminActor is a server admin acting through /admin/v1.
type AdminActor struct {
	// UserID is the panel session's user (lps_); nil for an lpa_ token.
	UserID *uuid.UUID
	// TokenID names the admin token or panel session (audit).
	TokenID *uuid.UUID
	IP, UA  string
}

func (a AdminActor) id() uuid.UUID {
	if a.UserID == nil {
		return uuid.Nil
	}
	return *a.UserID
}

// AdminRuleInput is the body of PUT /admin/v1/vaults/{id}/folders: the
// public PUT body (§8.9); an id (a replace) is refused.
type AdminRuleInput struct {
	ID     string   `json:"id,omitempty"`
	Prefix string   `json:"prefix"`
	ACL    []ACLRow `json:"acl"`
}

// AdminSaved is the PUT answer (the public one).
type AdminSaved struct {
	ID      uuid.UUID
	Prefix  string
	Rekeyed int
}

// ManagerNotifier tells the rest of a rule's allow-list and the book
// Admins that an admin added a manager (§8.2). Optional.
type ManagerNotifier func(ctx context.Context, vaultID uuid.UUID, allowList []uuid.UUID, actor uuid.UUID)

// ActionRuleManagerAdd is the payload "change" of a folder.rule.update
// row written by the managers route.
const ActionRuleManagerAdd = "manager_add"

func coded(status int, code string, base error) error {
	return &domain.CodedError{Status: status, Code: code, Base: base}
}

var (
	errInvalidPrefix     = coded(http.StatusUnprocessableEntity, "invalid_prefix", domain.ErrValidation)
	errRuleExists        = coded(http.StatusConflict, "rule_exists", domain.ErrConflict)
	errFolderDenied      = coded(http.StatusForbidden, "folder_denied", domain.ErrForbidden)
	errRuleUpdateRefused = coded(http.StatusConflict, "rule_update_refused", domain.ErrConflict)
	errRuleHasManager    = coded(http.StatusConflict, "rule_has_managers", domain.ErrConflict)
)

// aclCode maps a parseACL refusal to its wire error.
func aclCode(code string) error {
	switch code {
	case "rule_lockout":
		return coded(http.StatusConflict, code, domain.ErrConflict)
	default: // invalid_acl, group_not_found, org_required, remote_*
		return coded(http.StatusUnprocessableEntity, code, domain.ErrValidation)
	}
}

func (h *Handlers) adminAudit(a AdminActor, action string, payload map[string]any) domain.AuditEntry {
	payload["actor"] = "admin"
	if a.TokenID != nil {
		payload["token_id"] = a.TokenID.String()
	}
	raw, _ := json.Marshal(payload)
	e := domain.AuditEntry{UserID: a.UserID, Action: action, Payload: raw}
	if a.IP != "" {
		ip := a.IP
		e.IP = &ip
	}
	if a.UA != "" {
		ua := a.UA
		e.UserAgent = &ua
	}
	return e
}

// adminGate: the feature on, and no writes on a one-way mirror.
func (h *Handlers) adminGate(ctx context.Context, vaultID uuid.UUID) error {
	if !h.Enabled {
		return domain.ErrNotFound
	}
	if h.MirrorCheck != nil && h.MirrorCheck(ctx, vaultID) {
		return domain.ErrMirrorReadOnly
	}
	return nil
}

// localRule finds one of the book's own rules (never a folder a followed
// book's home signed: those are home's to change).
func (h *Handlers) localRule(ctx context.Context, vaultID, ruleID uuid.UUID) (*Rule, error) {
	rules, err := h.svc.store.LoadRules(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		if r.ID == ruleID {
			return r, nil
		}
	}
	return nil, domain.ErrNotFound
}

// AdminSaveRule creates a rule. An admin never replaces an allow-list
// (409 rule_update_refused): a replace could add the admin, or anyone,
// to a restricted folder whose managers are still there (§8.2). The
// book's managers change it through the public route; after every
// manager left, an admin adds one through POST …/managers.
//
// A new rule may not sit inside another restricted folder: its prefix
// and note count would tell the admin about paths no admin may see (403
// folder_denied). Book members with write level there nest rules.
func (h *Handlers) AdminSaveRule(ctx context.Context, vaultID uuid.UUID, a AdminActor, in AdminRuleInput) (AdminSaved, error) {
	if err := h.adminGate(ctx, vaultID); err != nil {
		return AdminSaved{}, err
	}
	if in.ID != "" {
		return AdminSaved{}, errRuleUpdateRefused
	}
	prefix, ok := NormalizePrefix(in.Prefix)
	if !ok {
		return AdminSaved{}, errInvalidPrefix
	}
	// A cheap early refusal from the cache; the check that counts runs
	// again in the save transaction, under the book's rule lock, so a
	// parent rule created at the same moment cannot slip in (LUMI-356).
	all, err := h.svc.Rules(ctx, vaultID)
	if err != nil {
		return AdminSaved{}, err
	}
	if nestedIn(all, prefix) {
		return AdminSaved{}, errFolderDenied
	}
	acl, code, err := h.parseACL(ctx, vaultID, in.ACL)
	if err != nil {
		return AdminSaved{}, err
	}
	if code != "" {
		return AdminSaved{}, aclCode(code)
	}
	w := RuleWrite{VaultID: vaultID, Prefix: prefix, ACL: acl, Actor: a.id(), Rekey: true,
		Audit: h.adminAudit(a, ActionRuleCreate, map[string]any{"prefix": prefix, "acl_rows": len(acl)}),
		Check: func(_ context.Context, rules []*Rule) error {
			if nestedIn(rules, prefix) {
				return errFolderDenied
			}
			return nil
		}}
	id, done, err := h.store.SaveRule(ctx, w)
	if errors.Is(err, ErrRuleExists) {
		return AdminSaved{}, errRuleExists
	}
	if err != nil {
		return AdminSaved{}, err
	}
	h.afterAdminWrite(ctx, vaultID, done)
	return AdminSaved{ID: id, Prefix: prefix, Rekeyed: len(done)}, nil
}

// nestedIn reports whether prefix lies inside another rule of rules (a
// rule on the same folder is not "another": the create answers
// rule_exists).
func nestedIn(rules []*Rule, prefix string) bool {
	fold := Fold(prefix)
	for _, r := range rules {
		if r.PrefixFold != fold && r.Matches(prefix) {
			return true
		}
	}
	return false
}

// AdminDeleteRule removes one of the book's rules. Its notes stay where
// they are and follow the book access again (§15.2: step-up, checked by
// the admin handler).
func (h *Handlers) AdminDeleteRule(ctx context.Context, vaultID, ruleID uuid.UUID, a AdminActor) error {
	if err := h.adminGate(ctx, vaultID); err != nil {
		return err
	}
	rule, err := h.localRule(ctx, vaultID, ruleID)
	if err != nil {
		return err
	}
	audit := h.adminAudit(a, ActionRuleDelete, map[string]any{"prefix": rule.Prefix, "rule_id": rule.ID.String()})
	if err := h.store.DeleteRule(ctx, vaultID, ruleID, a.id(), audit); err != nil {
		return err
	}
	h.afterAdminWrite(ctx, vaultID, nil)
	return nil
}

// AdminAddManager adds a write-level manager (a user or a group) to a
// rule none of whose write subjects resolves to an active user any more
// and none of whose remote writers is on a live trusted link (§8.2:
// every manager left). A rule that still has one answers 409
// rule_has_managers: its managers change it through the public route.
// The new manager must itself resolve to an active user (409
// rule_lockout). The rest of the allow-list and the book Admins are told.
func (h *Handlers) AdminAddManager(ctx context.Context, vaultID, ruleID uuid.UUID, a AdminActor, kind string, subject uuid.UUID) error {
	if err := h.adminGate(ctx, vaultID); err != nil {
		return err
	}
	if (kind != SubjectUser && kind != SubjectGroup) || subject == uuid.Nil {
		return aclCode("invalid_acl")
	}
	rule, err := h.localRule(ctx, vaultID, ruleID)
	if err != nil {
		return err
	}
	snap, err := h.svc.acc.Snapshot(ctx)
	if err != nil {
		return err
	}
	if kind == SubjectGroup && (snap == nil || !snap.Exists || snap.Groups[subject] == nil) {
		return aclCode("group_not_found")
	}
	added, err := h.activeUsers(ctx, snap, []ACL{{SubjectKind: kind, SubjectID: &subject, Level: Write}}, Write)
	if err != nil {
		return err
	}
	if len(added) == 0 {
		return aclCode("rule_lockout")
	}
	// The manager check and the write run under the rule's row lock:
	// two admins adding managers at once serialise, and the second sees
	// the first one's manager (409 rule_has_managers), never a lost row.
	// It asks only the transaction it runs in: one that waited for a second
	// connection could hold up the whole pool. So the remote writers are
	// looked up before it, and one added since counts as a manager.
	remote, err := h.remoteWriters(ctx, vaultID, rule.ACL)
	if err != nil {
		return err
	}
	var stored []ACL
	rebuild := func(ctx context.Context, active ActiveUsers, current []ACL) ([]ACL, error) {
		managers, err := h.activeUsersWith(ctx, active, snap, current, Write)
		if err != nil {
			return nil, err
		}
		if len(managers) > 0 {
			return nil, errRuleHasManager
		}
		for _, x := range current {
			if key, ok := remoteWriter(x); ok {
				if live, known := remote[key]; live || !known {
					return nil, errRuleHasManager
				}
			}
		}
		acl := make([]ACL, 0, len(current)+1)
		found := false
		for _, x := range current {
			if x.SubjectKind == kind && x.SubjectID != nil && *x.SubjectID == subject {
				x.Level, found = Write, true
			}
			acl = append(acl, x)
		}
		if !found {
			id := subject
			acl = append(acl, ACL{SubjectKind: kind, SubjectID: &id, Level: Write})
		}
		if len(acl) > MaxACLRows {
			return nil, aclCode("invalid_acl")
		}
		stored = acl
		return acl, nil
	}
	audit := h.adminAudit(a, ActionRuleUpdate, map[string]any{
		"prefix": rule.Prefix, "rule_id": rule.ID.String(),
		"change": ActionRuleManagerAdd, "subject_kind": kind, "subject_id": subject.String(),
	})
	w := RuleWrite{ID: rule.ID, VaultID: vaultID, Prefix: rule.Prefix, Actor: a.id(), Audit: audit, Rebuild: rebuild}
	if _, _, err := h.store.SaveRule(ctx, w); err != nil {
		if errors.Is(err, ErrRuleExists) {
			return errRuleExists
		}
		return err
	}
	h.afterAdminWrite(ctx, vaultID, nil)
	if h.ManagerNotice != nil {
		everyone, err := h.activeUsers(ctx, snap, stored, Read)
		if err == nil {
			list := make([]uuid.UUID, 0, len(everyone))
			for u := range everyone {
				if u != a.id() {
					list = append(list, u)
				}
			}
			h.ManagerNotice(context.WithoutCancel(ctx), vaultID, list, a.id())
		}
	}
	return nil
}

// remoteWriter names a remote write row as RemoteManager does.
func remoteWriter(a ACL) (key [2]string, ok bool) {
	if a.Level < Write || a.SubjectRef == "" {
		return key, false
	}
	switch a.SubjectKind {
	case SubjectRemoteUser:
		return [2]string{"user", a.SubjectRef}, true
	case SubjectRemoteGroup:
		return [2]string{"group", a.SubjectRef}, true
	}
	return key, false
}

// remoteWriters reports which remote write rows of acl still manage the
// rule (§8.2): a remote_user or remote_group writer counts while its
// server's trust is live and the book's link with that server is active.
// On a severed link or a revoked, expired or narrowed trust it does not.
// Without the federation wired no remote row can be live.
func (h *Handlers) remoteWriters(ctx context.Context, vaultID uuid.UUID, acl []ACL) (map[[2]string]bool, error) {
	out := map[[2]string]bool{}
	for _, a := range acl {
		key, ok := remoteWriter(a)
		if !ok {
			continue
		}
		live := false
		if h.RemoteManager != nil {
			var err error
			if live, err = h.RemoteManager(ctx, vaultID, key[0], key[1]); err != nil {
				return nil, err
			}
		}
		out[key] = live
	}
	return out, nil
}

func (h *Handlers) afterAdminWrite(ctx context.Context, vaultID uuid.UUID, done []Rekeyed) {
	h.svc.Invalidate(&vaultID)
	if h.rekey != nil && len(done) > 0 {
		h.rekey.AfterRekey(context.WithoutCancel(ctx), vaultID, done)
	}
	if h.notify != nil {
		h.notify.VaultUpdated(vaultID, "folders")
	}
}

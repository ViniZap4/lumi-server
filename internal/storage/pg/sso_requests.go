package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
)

// Domain rules and access requests of single sign-on
// (docs/SPEC-ENTERPRISE.md §10.7, migration 0031).
//
// Lock order: the identity (advisory), its provider, its request, then
// users. Everything that gives an identity to somebody takes the first,
// so a sign-in and two administrators decide one after the other.

func lockIdentity(ctx context.Context, tx pgx.Tx, issuer, subject string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('sso_identity:' || $1::text || '|' || $2::text, 0))`, issuer, subject)
	return errMap(err)
}

// lockIdentityOf is lockIdentity for an identity of user; a missing one
// locks nothing.
func lockIdentityOf(ctx context.Context, tx pgx.Tx, user, id uuid.UUID) error {
	var issuer, subject string
	err := tx.QueryRow(ctx, `SELECT issuer, subject FROM external_identities WHERE id = $1 AND user_id = $2`, id, user).Scan(&issuer, &subject)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return errMap(err)
	}
	return lockIdentity(ctx, tx, issuer, subject)
}

func violated(err error, constraint string) bool {
	var e *pgconn.PgError
	return errors.As(err, &e) && e.ConstraintName == constraint
}

// ---- rules ---------------------------------------------------------------------

// writeRules replaces the rules of p, whose row this transaction holds.
func writeRules(ctx context.Context, tx pgx.Tx, p sso.ProviderRow) error {
	// Groups first, in one order: a group deleted at the same time waits
	// for us or is already gone.
	want := map[uuid.UUID]bool{}
	for _, r := range p.Rules {
		for _, g := range r.GroupIDs {
			want[g] = true
		}
	}
	if len(want) > 0 {
		tag, err := tx.Exec(ctx, `SELECT id FROM groups WHERE id = ANY($1::uuid[]) ORDER BY id FOR KEY SHARE`, slices.Collect(maps.Keys(want)))
		if err != nil {
			return errMap(err)
		}
		if int(tag.RowsAffected()) != len(want) {
			return domain.ErrUnknownGroup
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sso_domain_rules WHERE provider_id = $1`, p.ID); err != nil {
		return errMap(err)
	}
	for i, r := range p.Rules {
		if _, err := tx.Exec(ctx, `INSERT INTO sso_domain_rules (id, provider_id, position, domain, action) VALUES ($1, $2, $3, $4, $5)`,
			r.ID, p.ID, i, r.Domain, r.Action); err != nil {
			return errMap(err)
		}
		if len(r.GroupIDs) == 0 {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sso_domain_rule_groups (rule_id, group_id) SELECT $1, g FROM unnest($2::uuid[]) g`, r.ID, r.GroupIDs); err != nil {
			return errMap(err)
		}
	}
	return nil
}

func scanRules(raw []byte, p *sso.ProviderRow) error {
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, &p.Rules); err != nil {
		return fmt.Errorf("sso store: provider rules: %w", err)
	}
	return nil
}

// ---- requests ------------------------------------------------------------------

const requestCols = `r.id, r.provider_id, r.issuer, r.subject, COALESCE(r.stable_subject, ''), r.email, r.email_verified, r.domain,
       r.name, r.suggested_username, r.attempts, r.first_seen_at, r.last_seen_at,
       CASE WHEN r.link_identity_id IS NOT NULL THEN 'linking' ELSE r.state END`

func requestDest(r *sso.AccessRequest) []any {
	return []any{&r.ID, &r.ProviderID, &r.Issuer, &r.Subject, &r.StableSubject, &r.Email, &r.EmailVerified, &r.Domain,
		&r.Name, &r.SuggestedUsername, &r.Attempts, &r.FirstSeenAt, &r.LastSeenAt, &r.State}
}

// expiredRequest is a pending request older than $1 (sso.PendingRequestTTL).
const expiredRequest = `state = 'pending' AND link_identity_id IS NULL
   AND GREATEST(last_seen_at, COALESCE(decided_at, last_seen_at)) < NOW() - $1::interval`

func identityTaken(ctx context.Context, tx pgx.Tx, issuer, subject string) (bool, error) {
	var taken bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM external_identities WHERE issuer = $1 AND subject = $2)`, issuer, subject).Scan(&taken)
	return taken, errMap(err)
}

func (s *SSOStore) RecordRequest(ctx context.Context, r sso.AccessRequest, maxPending int) (sso.RequestOutcome, error) {
	out := sso.RequestRecorded
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockIdentity(ctx, tx, r.Issuer, r.Subject); err != nil {
			return err
		}
		if taken, err := identityTaken(ctx, tx, r.Issuer, r.Subject); err != nil || taken {
			return err // taken: decided while this sign-in was under way
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sso_access_requests WHERE `+expiredRequest+` AND issuer = $2 AND subject = $3`,
			sso.PendingRequestTTL, r.Issuer, r.Subject); err != nil {
			return errMap(err)
		}
		var state string
		err := tx.QueryRow(ctx, `
UPDATE sso_access_requests
   SET provider_id = CASE WHEN state = 'blocked' OR link_identity_id IS NOT NULL THEN provider_id ELSE $3 END, stable_subject = NULLIF($4, ''), email = $5, email_verified = $6, domain = $7, name = $8,
       suggested_username = $9, attempts = LEAST(attempts, 999999) + 1, last_seen_at = NOW()
 WHERE issuer = $1 AND subject = $2
RETURNING state`, r.Issuer, r.Subject, r.ProviderID, r.StableSubject, r.Email, r.EmailVerified, r.Domain, r.Name, r.SuggestedUsername).Scan(&state)
		if err == nil {
			if state == sso.RequestBlocked {
				out = sso.RequestIsBlocked
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return errMap(err)
		}
		// One insert at a time per provider, so the queue has a real end.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('sso_requests:' || $1::text, 0))`, r.ProviderID.String()); err != nil {
			return errMap(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sso_access_requests WHERE `+expiredRequest+` AND provider_id = $2`,
			sso.PendingRequestTTL, r.ProviderID); err != nil {
			return errMap(err)
		}
		var pending int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM sso_access_requests WHERE provider_id = $1 AND state = 'pending' AND link_identity_id IS NULL`, r.ProviderID).Scan(&pending); err != nil {
			return errMap(err)
		}
		if pending >= maxPending {
			out = sso.RequestQueueFull
			return nil
		}
		_, err = tx.Exec(ctx, `
INSERT INTO sso_access_requests (provider_id, issuer, subject, stable_subject, email, email_verified, domain, name, suggested_username)
VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $8, $9)`,
			r.ProviderID, r.Issuer, r.Subject, r.StableSubject, r.Email, r.EmailVerified, r.Domain, r.Name, r.SuggestedUsername)
		return errMap(err)
	})
	return out, err
}

func (s *SSOStore) GetRequest(ctx context.Context, id uuid.UUID) (sso.AccessRequest, error) {
	var r sso.AccessRequest
	err := s.pool.QueryRow(ctx, `SELECT `+requestCols+` FROM sso_access_requests r WHERE r.id = $1`, id).Scan(requestDest(&r)...)
	return r, errMap(err)
}

func (s *SSOStore) ListRequests(ctx context.Context, f sso.RequestFilter) ([]sso.AccessRequest, bool, int, error) {
	var pending int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM sso_access_requests WHERE state = 'pending' AND link_identity_id IS NULL`).Scan(&pending); err != nil {
		return nil, false, 0, errMap(err)
	}
	where := `r.state = 'pending' AND r.link_identity_id IS NULL`
	switch f.State {
	case sso.RequestLinking:
		where = `r.state = 'pending' AND r.link_identity_id IS NOT NULL`
	case sso.RequestBlocked:
		where = `r.state = 'blocked'`
	}
	rows, err := s.pool.Query(ctx, `
SELECT `+requestCols+`, u.id, COALESCE(u.username, ''), i.linked_at,
       CASE WHEN r.email_verified AND r.email <> '' THEN
         (SELECT jsonb_agg(jsonb_build_object('id', c.id, 'username', c.username, 'display_name', c.display_name))
            FROM (SELECT id, username, display_name FROM users
                   WHERE lower(email) = lower(r.email) AND disabled_at IS NULL ORDER BY username LIMIT 3) c) END
  FROM sso_access_requests r
  LEFT JOIN external_identities i ON i.id = r.link_identity_id
  LEFT JOIN users u ON u.id = i.user_id
 WHERE `+where+`
   AND ($1::uuid IS NULL OR r.provider_id = $1)
   AND ($2 = '' OR r.email ILIKE $2 ESCAPE '\' OR r.name ILIKE $2 ESCAPE '\' OR r.suggested_username ILIKE $2 ESCAPE '\')
   AND ($3::timestamptz IS NULL OR (r.last_seen_at, r.id) < ($3, $4::uuid))
 ORDER BY r.last_seen_at DESC, r.id DESC
 LIMIT $5`, f.ProviderID, likePattern(f.Query), f.Before, f.BeforeID, f.Limit+1)
	if err != nil {
		return nil, false, 0, errMap(err)
	}
	defer rows.Close()
	out := []sso.AccessRequest{}
	for rows.Next() {
		var r sso.AccessRequest
		var uid *uuid.UUID
		var username string
		var linked *time.Time
		var cand []byte
		if err := rows.Scan(append(requestDest(&r), &uid, &username, &linked, &cand)...); err != nil {
			return nil, false, 0, errMap(err)
		}
		if uid != nil && linked != nil {
			r.Link = &sso.RequestLink{User: sso.UserName{ID: *uid, Username: username}, ExpiresAt: linked.Add(sso.RequestLinkTTL)}
		}
		if len(cand) > 0 {
			if err := json.Unmarshal(cand, &r.Candidates); err != nil {
				return nil, false, 0, err
			}
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, 0, errMap(err)
	}
	more := len(out) > f.Limit
	if more {
		out = out[:f.Limit]
	}
	return out, more, pending, nil
}

func (s *SSOStore) TakenUsernames(ctx context.Context, names []string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT username FROM users WHERE username = ANY($1::text[])`, names)
	if err != nil {
		return nil, errMap(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	return out, errMap(err)
}

// lockRequest takes the locks of a decision and reads the request again.
func lockRequest(ctx context.Context, tx pgx.Tx, id uuid.UUID) (r sso.AccessRequest, providerEnabled bool, err error) {
	if err = tx.QueryRow(ctx, `SELECT issuer, subject FROM sso_access_requests WHERE id = $1`, id).Scan(&r.Issuer, &r.Subject); err != nil {
		return r, false, errMap(err)
	}
	if err = lockIdentity(ctx, tx, r.Issuer, r.Subject); err != nil {
		return r, false, err
	}
	// Shared: the provider cannot be disabled or deleted before we commit.
	if err = tx.QueryRow(ctx, `
SELECT p.enabled FROM identity_providers p
 WHERE p.id = (SELECT provider_id FROM sso_access_requests WHERE id = $1) FOR SHARE`, id).Scan(&providerEnabled); err != nil {
		return r, false, errMap(err)
	}
	err = tx.QueryRow(ctx, `SELECT `+requestCols+` FROM sso_access_requests r WHERE r.id = $1 FOR UPDATE`, id).Scan(requestDest(&r)...)
	return r, providerEnabled, errMap(err)
}

// lockOpenRequest is lockRequest for a decision that gives the identity
// to somebody.
func lockOpenRequest(ctx context.Context, tx pgx.Tx, d sso.RequestDecision) (sso.AccessRequest, error) {
	r, enabled, err := lockRequest(ctx, tx, d.ID)
	if err != nil {
		return r, err
	}
	if r.State != sso.RequestPending {
		return r, sso.ErrRequestNotPending
	}
	if !enabled {
		return r, sso.ErrProviderDisabled
	}
	if taken, err := identityTaken(ctx, tx, r.Issuer, r.Subject); err != nil {
		return r, err
	} else if taken {
		return r, sso.ErrIdentityInUse
	}
	if d.Actor != nil {
		if _, err := tx.Exec(ctx, `SELECT set_config('lumi.actor_id', $1, true)`, d.Actor.String()); err != nil {
			return r, errMap(err)
		}
	}
	return r, nil
}

// insertRequestIdentity links the identity of r to user.
func insertRequestIdentity(ctx context.Context, tx pgx.Tx, r sso.AccessRequest, d sso.RequestDecision, user uuid.UUID, confirmed bool) (id uuid.UUID, linkedAt time.Time, err error) {
	stable := ""
	if d.StableSubject {
		stable = r.StableSubject
	}
	err = errMap(tx.QueryRow(ctx, `
INSERT INTO external_identities (user_id, provider_id, issuer, subject, confirmed_at, stable_subject, admitted_domain)
VALUES ($1, $2, $3, $4, CASE WHEN $5::boolean THEN NOW() END, NULLIF($6, ''), $7)
RETURNING id, linked_at`, user, r.ProviderID, r.Issuer, r.Subject, confirmed, stable, r.Domain).Scan(&id, &linkedAt))
	if errors.Is(err, domain.ErrConflict) {
		err = sso.ErrIdentityInUse
	}
	return id, linkedAt, err
}

func (s *SSOStore) ApproveRequest(ctx context.Context, d sso.RequestDecision, nu sso.NewUser) (sso.UserInfo, error) {
	u := sso.UserInfo{ID: uuid.New(), Username: nu.Username}
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		r, err := lockOpenRequest(ctx, tx, d)
		if err != nil {
			return err
		}
		// The email only when it was verified and no active account has it.
		_, err = tx.Exec(ctx, `
INSERT INTO users (id, username, password_hash, display_name, email, email_verified_at, password_set)
SELECT $1, $2, $3, $4, e.email, CASE WHEN e.email IS NOT NULL THEN NOW() END, FALSE
  FROM (SELECT CASE WHEN $6::boolean AND $5::text <> '' AND NOT EXISTS (
          SELECT 1 FROM users WHERE lower(email) = lower($5::text) AND disabled_at IS NULL) THEN $5::text END AS email) e`,
			u.ID, nu.Username, nu.PasswordHash, sso.PersonName(r.Name), r.Email, r.EmailVerified)
		if violated(err, "users_username_key") {
			return sso.ErrUsernameTaken
		}
		if err != nil {
			return errMap(err)
		}
		if err := setNewOrgRole(ctx, tx, u.ID, nu.OrgRole); err != nil {
			return err
		}
		if _, _, err := insertRequestIdentity(ctx, tx, r, d, u.ID, true); err != nil {
			return err
		}
		joined, err := joinGroups(ctx, tx, u.ID, nu.Groups, d.Actor)
		if err != nil {
			return err
		}
		if joined != len(nu.Groups) {
			return domain.ErrUnknownGroup
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sso_access_requests WHERE id = $1`, d.ID); err != nil {
			return errMap(err)
		}
		return insertAudit(ctx, tx, d.Audit(r, &u))
	})
	return u, err
}

// setNewOrgRole gives a new account the provider's default role instead
// of the organization's, which the users trigger added (§10.3). Never
// owner or admin.
func setNewOrgRole(ctx context.Context, tx pgx.Tx, user uuid.UUID, role string) error {
	if role != "member" && role != "guest" {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE org_members SET role = $2 WHERE user_id = $1 AND role IN ('member', 'guest')`, user, role)
	return errMap(err)
}

// joinGroups adds a new account to the groups that still exist, as a
// member that the claim mapping never removes.
func joinGroups(ctx context.Context, tx pgx.Tx, user uuid.UUID, groups []uuid.UUID, by *uuid.UUID) (int, error) {
	if len(groups) == 0 {
		return 0, nil
	}
	tag, err := tx.Exec(ctx, `
INSERT INTO group_members (group_id, user_id, role, added_by)
SELECT g.id, $1, 'member', $3 FROM (SELECT id FROM groups WHERE id = ANY($2::uuid[]) ORDER BY id FOR KEY SHARE) g`, user, groups, by)
	return int(tag.RowsAffected()), errMap(err)
}

func (s *SSOStore) LinkRequest(ctx context.Context, d sso.RequestDecision, user uuid.UUID) (sso.RequestLink, error) {
	var out sso.RequestLink
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		r, err := lockOpenRequest(ctx, tx, d)
		if err != nil {
			return err
		}
		// Held: the account cannot become a server admin meanwhile.
		u, err := scanUserInfo(tx.QueryRow(ctx, `SELECT `+userInfoCols+` FROM users WHERE id = $1 FOR UPDATE`, user))
		switch {
		case errors.Is(err, domain.ErrNotFound):
			return sso.ErrUnknownUser
		case err != nil:
			return err
		case u.ServerAdmin:
			return sso.ErrServerAdminTarget
		case u.Disabled:
			return sso.ErrUserDisabled
		}
		var has bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM external_identities WHERE user_id = $1 AND provider_id = $2)`, user, r.ProviderID).Scan(&has); err != nil {
			return errMap(err)
		}
		if has {
			return sso.ErrUserHasIdentity
		}
		id, linkedAt, err := insertRequestIdentity(ctx, tx, r, d, user, false)
		if err != nil {
			return err
		}
		out = sso.RequestLink{User: sso.UserName{ID: u.ID, Username: u.Username}, ExpiresAt: linkedAt.Add(sso.RequestLinkTTL)}
		if _, err := tx.Exec(ctx, `UPDATE sso_access_requests SET link_identity_id = $2, decided_at = NOW() WHERE id = $1`, d.ID, id); err != nil {
			return errMap(err)
		}
		if _, err := NewSessionStore(s.pool.Pool).DeleteSessionsForUser(withTx(ctx, tx), user); err != nil {
			return err
		}
		return insertAudit(ctx, tx, d.Audit(r, &u))
	})
	return out, err
}

// dropRequestLink removes the unconfirmed link of a locked request.
func dropRequestLink(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	_, err := tx.Exec(ctx, `
DELETE FROM external_identities WHERE confirmed_at IS NULL
   AND id = (SELECT link_identity_id FROM sso_access_requests WHERE id = $1)`, id)
	return errMap(err)
}

func (s *SSOStore) SetRequestBlocked(ctx context.Context, d sso.RequestDecision, blocked bool) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		r, _, err := lockRequest(ctx, tx, d.ID)
		if err != nil {
			return err
		}
		if blocked == (r.State == sso.RequestBlocked) {
			return nil // already so
		}
		state := sso.RequestPending
		if blocked {
			state = sso.RequestBlocked
			if err := dropRequestLink(ctx, tx, d.ID); err != nil {
				return err
			}
		} else if taken, err := identityTaken(ctx, tx, r.Issuer, r.Subject); err != nil {
			return err
		} else if taken { // it was linked while blocked: nothing to ask
			if _, err := tx.Exec(ctx, `DELETE FROM sso_access_requests WHERE id = $1`, d.ID); err != nil {
				return errMap(err)
			}
			return insertAudit(ctx, tx, d.Audit(r, nil))
		}
		if _, err := tx.Exec(ctx, `UPDATE sso_access_requests SET state = $2, decided_at = NOW() WHERE id = $1`, d.ID, state); err != nil {
			return errMap(err)
		}
		return insertAudit(ctx, tx, d.Audit(r, nil))
	})
}

func (s *SSOStore) DeleteRequest(ctx context.Context, d sso.RequestDecision) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		r, _, err := lockRequest(ctx, tx, d.ID)
		if err != nil {
			return err
		}
		if err := dropRequestLink(ctx, tx, d.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sso_access_requests WHERE id = $1`, d.ID); err != nil {
			return errMap(err)
		}
		return insertAudit(ctx, tx, d.Audit(r, nil))
	})
}

// expiredLink is an unconfirmed identity i older than $1
// (sso.RequestLinkTTL).
const expiredLink = `i.confirmed_at IS NULL AND i.linked_at < NOW() - $1::interval`

func (s *SSOStore) ExpireRequestLinks(ctx context.Context) error {
	rows, err := s.pool.Query(ctx, `
SELECT i.user_id, i.id FROM external_identities i JOIN sso_access_requests r ON r.link_identity_id = i.id WHERE `+expiredLink, sso.RequestLinkTTL)
	if err != nil {
		return errMap(err)
	}
	type link struct{ User, ID uuid.UUID }
	links, err := pgx.CollectRows(rows, pgx.RowToStructByPos[link])
	if err != nil {
		return errMap(err)
	}
	for _, l := range links {
		if err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
			if err := lockIdentityOf(ctx, tx, l.User, l.ID); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `DELETE FROM external_identities i WHERE `+expiredLink+` AND i.id = $2`, sso.RequestLinkTTL, l.ID)
			return errMap(err)
		}); err != nil {
			return err
		}
	}
	return nil
}

// forgetPerson keeps the identity of a request and nothing else about it.
const forgetPerson = `email = '', email_verified = FALSE, domain = '', name = '', suggested_username = ''`

func (s *SSOStore) SweepRequests(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM sso_access_requests WHERE `+expiredRequest, sso.PendingRequestTTL); err != nil {
		return errMap(err)
	}
	_, err := s.pool.Exec(ctx, `
UPDATE sso_access_requests SET `+forgetPerson+`
 WHERE state = 'blocked' AND last_seen_at < NOW() - $1::interval AND (email <> '' OR domain <> '' OR name <> '' OR suggested_username <> '')`, sso.BlockedRequestTTL)
	return errMap(err)
}

func (s *SSOStore) RecordFirstConsent(ctx context.Context, user uuid.UUID, c domain.Consent) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO user_consents (user_id, tos_version, privacy_version, accepted_at, ip)
SELECT $1, $2, $3, NOW(), $4::inet WHERE NOT EXISTS (SELECT 1 FROM user_consents WHERE user_id = $1)`,
		user, c.TosVersion, c.PrivacyVersion, nullableStringPtr(c.IP))
	return errMap(err)
}

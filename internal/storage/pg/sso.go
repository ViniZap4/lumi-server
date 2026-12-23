package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
)

// SSOStore implements sso.Store (docs/SPEC-ENTERPRISE.md §9–§12,
// migration 0021). States, tickets and bindings are stored as hashes;
// secrets arrive already sealed.
type SSOStore struct {
	pool db
}

func NewSSOStore(pool *pgxpool.Pool) *SSOStore { return &SSOStore{pool: db{pool}} }

var _ sso.Store = (*SSOStore)(nil)

const providerCols = `id, slug, display_name, kind, issuer, COALESCE(discovery_url, ''), client_id,
       client_secret_enc, COALESCE(secret_key_id, ''), scopes, config, enabled, created_by, created_at, updated_at,
       access_requests, rules_unmatched,
       (SELECT jsonb_agg(jsonb_build_object('id', r.id, 'domain', r.domain, 'action', r.action, 'group_ids',
                 (SELECT COALESCE(jsonb_agg(g.group_id ORDER BY g.group_id), '[]') FROM sso_domain_rule_groups g WHERE g.rule_id = r.id))
               ORDER BY r.position)
          FROM sso_domain_rules r WHERE r.provider_id = identity_providers.id)`

func scanProvider(row pgx.Row) (sso.ProviderRow, error) {
	var p sso.ProviderRow
	var cfg, rules []byte
	if err := row.Scan(&p.ID, &p.Slug, &p.DisplayName, &p.Kind, &p.Issuer, &p.DiscoveryURL, &p.ClientID,
		&p.SecretEnc, &p.SecretKeyID, &p.Scopes, &cfg, &p.Enabled, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt,
		&p.AccessRequests, &p.RulesUnmatched, &rules); err != nil {
		return sso.ProviderRow{}, errMap(err)
	}
	if len(cfg) > 0 {
		if err := json.Unmarshal(cfg, &p.Config); err != nil {
			return sso.ProviderRow{}, fmt.Errorf("sso store: provider config: %w", err)
		}
	}
	if err := scanRules(rules, &p); err != nil {
		return sso.ProviderRow{}, err
	}
	return p, nil
}

func (s *SSOStore) ListProviders(ctx context.Context) ([]sso.ProviderRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+providerCols+` FROM identity_providers ORDER BY slug`)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	var out []sso.ProviderRow
	for rows.Next() {
		p, err := scanProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SSOStore) GetProvider(ctx context.Context, id uuid.UUID) (sso.ProviderRow, error) {
	return scanProvider(s.pool.QueryRow(ctx, `SELECT `+providerCols+` FROM identity_providers WHERE id = $1`, id))
}

func scopesOf(p sso.ProviderRow) []string {
	if p.Scopes == nil {
		return []string{}
	}
	return p.Scopes
}

func (s *SSOStore) CreateProvider(ctx context.Context, p sso.ProviderRow) (sso.ProviderRow, error) {
	cfg, _ := json.Marshal(p.Config)
	var out sso.ProviderRow
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
INSERT INTO identity_providers (id, slug, display_name, kind, issuer, discovery_url, client_id,
                                client_secret_enc, secret_key_id, scopes, config, enabled, created_by, access_requests, rules_unmatched)
VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8, NULLIF($9, ''), $10, $11, $12, $13, $14, $15)`,
			p.ID, p.Slug, p.DisplayName, p.Kind, p.Issuer, p.DiscoveryURL, p.ClientID,
			p.SecretEnc, p.SecretKeyID, scopesOf(p), cfg, p.Enabled, p.CreatedBy, p.AccessRequests, p.RulesUnmatched)
		if err != nil {
			return errMap(err)
		}
		if err := writeRules(ctx, tx, p); err != nil {
			return err
		}
		out, err = scanProvider(tx.QueryRow(ctx, `SELECT `+providerCols+` FROM identity_providers WHERE id = $1`, p.ID))
		return err
	})
	return out, err
}

func (s *SSOStore) UpdateProvider(ctx context.Context, p sso.ProviderRow, rules bool) error {
	cfg, _ := json.Marshal(p.Config)
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
UPDATE identity_providers
   SET slug = $2, display_name = $3, issuer = $4, discovery_url = NULLIF($5, ''), client_id = $6,
       client_secret_enc = $7, secret_key_id = NULLIF($8, ''), scopes = $9, config = $10, enabled = $11,
       access_requests = $12, rules_unmatched = CASE WHEN $13::boolean THEN $14 ELSE rules_unmatched END, updated_at = NOW()
 WHERE id = $1`,
			p.ID, p.Slug, p.DisplayName, p.Issuer, p.DiscoveryURL, p.ClientID, p.SecretEnc, p.SecretKeyID,
			scopesOf(p), cfg, p.Enabled, p.AccessRequests, rules, p.RulesUnmatched)
		if err != nil {
			return errMap(err)
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		if !rules {
			return nil
		}
		return writeRules(ctx, tx, p)
	})
}

func (s *SSOStore) DeleteProvider(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM identity_providers WHERE id = $1`, id)
	if err != nil {
		return errMap(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *SSOStore) CreateState(ctx context.Context, st sso.State, maxLive int) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM sso_states WHERE expires_at <= NOW() - interval '1 hour'`); err != nil {
			return errMap(err)
		}
		var live int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM sso_states WHERE used_at IS NULL AND expires_at > NOW()`).Scan(&live); err != nil {
			return errMap(err)
		}
		if live >= maxLive {
			return domain.ErrRateLimited
		}
		_, err := tx.Exec(ctx, `
INSERT INTO sso_states (state_hash, provider_id, audience, nonce, pkce_verifier_enc, browser_binding_hash,
                        return_to, client, client_challenge, link_user_id, created_at, expires_at, link_session_ref)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NULLIF($13, ''))`,
			st.StateHash, st.ProviderID, st.Audience, st.Nonce, st.PKCEVerifierEnc, st.BrowserBindingHash,
			st.ReturnTo, st.Client, st.ClientChallenge, st.LinkUserID, st.CreatedAt, st.ExpiresAt, st.LinkSessionRef)
		return errMap(err)
	})
}

func (s *SSOStore) ConsumeState(ctx context.Context, hash string) (sso.State, error) {
	var st sso.State
	err := s.pool.QueryRow(ctx, `
UPDATE sso_states SET used_at = NOW()
 WHERE state_hash = $1 AND used_at IS NULL AND expires_at > NOW()
RETURNING state_hash, provider_id, audience, nonce, pkce_verifier_enc, browser_binding_hash,
          return_to, client, client_challenge, link_user_id, created_at, expires_at, COALESCE(link_session_ref, '')`, hash).
		Scan(&st.StateHash, &st.ProviderID, &st.Audience, &st.Nonce, &st.PKCEVerifierEnc, &st.BrowserBindingHash,
			&st.ReturnTo, &st.Client, &st.ClientChallenge, &st.LinkUserID, &st.CreatedAt, &st.ExpiresAt, &st.LinkSessionRef)
	if err != nil {
		return sso.State{}, errMap(err)
	}
	return st, nil
}

const identityCols = `id, user_id, provider_id, issuer, subject, linked_at, confirmed_at, last_login_at, COALESCE(stable_subject, ''), admitted_domain`

func scanIdentity(row pgx.Row) (sso.IdentityRow, error) {
	var r sso.IdentityRow
	err := row.Scan(&r.ID, &r.UserID, &r.ProviderID, &r.Issuer, &r.Subject, &r.LinkedAt, &r.ConfirmedAt, &r.LastLoginAt, &r.StableSubject, &r.AdmittedDomain)
	return r, errMap(err)
}

func (s *SSOStore) FindIdentity(ctx context.Context, issuer, subject string) (sso.IdentityRow, error) {
	return scanIdentity(s.pool.QueryRow(ctx, `SELECT `+identityCols+` FROM external_identities WHERE issuer = $1 AND subject = $2`, issuer, subject))
}

func (s *SSOStore) IdentitiesOfUser(ctx context.Context, user uuid.UUID) ([]sso.IdentityRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+identityCols+` FROM external_identities WHERE user_id = $1 ORDER BY linked_at`, user)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	var out []sso.IdentityRow
	for rows.Next() {
		r, err := scanIdentity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LinkIdentity also ends the identity's pending access request: it is
// somebody's now. A block stays, for when the link goes away, but only the
// identity: who the person is, is known from the account.
func (s *SSOStore) LinkIdentity(ctx context.Context, r sso.IdentityRow) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockIdentity(ctx, tx, r.Issuer, r.Subject); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO external_identities (user_id, provider_id, issuer, subject, confirmed_at, last_login_at)
VALUES ($1, $2, $3, $4, $5, $6)`, r.UserID, r.ProviderID, r.Issuer, r.Subject, r.ConfirmedAt, r.LastLoginAt); err != nil {
			return errMap(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sso_access_requests WHERE issuer = $1 AND subject = $2 AND state <> 'blocked'`, r.Issuer, r.Subject); err != nil {
			return errMap(err)
		}
		_, err := tx.Exec(ctx, `UPDATE sso_access_requests SET `+forgetPerson+` WHERE issuer = $1 AND subject = $2`, r.Issuer, r.Subject)
		return errMap(err)
	})
}

func (s *SSOStore) TouchIdentity(ctx context.Context, id uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE external_identities SET last_login_at = NOW() WHERE id = $1`, id)
	return errMap(err)
}

func (s *SSOStore) ConfirmIdentity(ctx context.Context, user, id uuid.UUID) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockIdentityOf(ctx, tx, user, id); err != nil {
			return err
		}
		// The link of an access request lasts 7 days, swept or not.
		tag, err := tx.Exec(ctx, `
UPDATE external_identities i SET confirmed_at = NOW()
 WHERE i.id = $2 AND i.user_id = $3 AND i.confirmed_at IS NULL
   AND NOT EXISTS (SELECT 1 FROM sso_access_requests r WHERE r.link_identity_id = i.id AND `+expiredLink+`)`, sso.RequestLinkTTL, id, user)
		if err != nil {
			return errMap(err)
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		_, err = tx.Exec(ctx, `DELETE FROM sso_access_requests WHERE link_identity_id = $1`, id)
		return errMap(err)
	})
}

func (s *SSOStore) EndUserSessions(ctx context.Context, user uuid.UUID) error {
	_, err := NewSessionStore(s.pool.Pool).DeleteSessionsForUser(ctx, user)
	return err
}

func (s *SSOStore) DeleteIdentity(ctx context.Context, user, id uuid.UUID) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockIdentityOf(ctx, tx, user, id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM external_identities WHERE id = $1 AND user_id = $2`, id, user)
		if err != nil {
			return errMap(err)
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		return nil
	})
}

func scanUserInfo(row pgx.Row) (sso.UserInfo, error) {
	var u sso.UserInfo
	err := row.Scan(&u.ID, &u.Username, &u.Email, &u.Disabled, &u.ServerAdmin)
	return u, errMap(err)
}

const userInfoCols = `id, username, COALESCE(email, ''), disabled_at IS NOT NULL, server_admin`

func (s *SSOStore) ActiveUsersByEmail(ctx context.Context, email string) ([]sso.UserInfo, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+userInfoCols+` FROM users WHERE lower(email) = lower($1) AND disabled_at IS NULL`, email)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	var out []sso.UserInfo
	for rows.Next() {
		u, err := scanUserInfo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *SSOStore) UserInfo(ctx context.Context, id uuid.UUID) (sso.UserInfo, error) {
	return scanUserInfo(s.pool.QueryRow(ctx, `SELECT `+userInfoCols+` FROM users WHERE id = $1`, id))
}

func (s *SSOStore) UsernameTaken(ctx context.Context, username string) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = $1)`, username).Scan(&ok)
	return ok, errMap(err)
}

func (s *SSOStore) CreateJITUser(ctx context.Context, nu sso.NewUser, id sso.IdentityRow, c domain.Consent) (domain.User, error) {
	u := domain.User{ID: uuid.New(), Username: nu.Username, PasswordHash: nu.PasswordHash, DisplayName: nu.DisplayName}
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockIdentity(ctx, tx, id.Issuer, id.Subject); err != nil {
			return err
		}
		// Shared: neither disabled nor changed before we commit.
		var same bool
		if err := tx.QueryRow(ctx, `SELECT enabled AND updated_at = $2 FROM identity_providers WHERE id = $1 FOR SHARE`,
			id.ProviderID, nu.ProviderUpdatedAt).Scan(&same); err != nil {
			return errMap(err)
		}
		if !same {
			return sso.ErrProviderChanged
		}
		// Blocked beats every rule and jit.
		var blocked bool
		if err := tx.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM sso_access_requests WHERE issuer = $1 AND subject = $2 AND state = 'blocked')`, id.Issuer, id.Subject).Scan(&blocked); err != nil {
			return errMap(err)
		}
		if blocked {
			return sso.ErrRequestBlocked
		}
		var email any
		if nu.Email != "" {
			email = nu.Email
		}
		if err := tx.QueryRow(ctx, `
INSERT INTO users (id, username, password_hash, display_name, email, email_verified_at, password_set)
VALUES ($1, $2, $3, $4, $5, CASE WHEN $5::text IS NULL THEN NULL ELSE NOW() END, FALSE)
RETURNING created_at`, u.ID, u.Username, u.PasswordHash, u.DisplayName, email).Scan(&u.CreatedAt); violated(err, "users_username_key") {
			return sso.ErrUsernameTaken
		} else if err != nil {
			return errMap(err)
		}
		if err := setNewOrgRole(ctx, tx, u.ID, nu.OrgRole); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO external_identities (user_id, provider_id, issuer, subject, confirmed_at, last_login_at, admitted_domain)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, u.ID, id.ProviderID, id.Issuer, id.Subject, id.ConfirmedAt, id.LastLoginAt, id.AdmittedDomain); err != nil {
			return errMap(err)
		}
		// A group deleted since the rule was read is skipped.
		if _, err := joinGroups(ctx, tx, u.ID, nu.Groups, nil); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sso_access_requests WHERE issuer = $1 AND subject = $2`, id.Issuer, id.Subject); err != nil {
			return errMap(err)
		}
		var ip any
		if c.IP != nil {
			ip = *c.IP
		}
		_, err := tx.Exec(ctx, `
INSERT INTO user_consents (user_id, tos_version, privacy_version, accepted_at, ip, user_agent)
VALUES ($1, $2, $3, NOW(), $4::inet, NULL)`, u.ID, c.TosVersion, c.PrivacyVersion, ip)
		return errMap(err)
	})
	if err != nil {
		return domain.User{}, err
	}
	return u, nil
}

func (s *SSOStore) UserSignInMethods(ctx context.Context, user uuid.UUID) (bool, int, error) {
	var pw bool
	var n int
	err := s.pool.QueryRow(ctx, `
SELECT u.password_set, (SELECT count(*) FROM external_identities e WHERE e.user_id = u.id AND e.confirmed_at IS NOT NULL)
  FROM users u WHERE u.id = $1`, user).Scan(&pw, &n)
	return pw, n, errMap(err)
}

func (s *SSOStore) CreatePendingLink(ctx context.Context, l sso.PendingLink) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM sso_pending_links WHERE expires_at <= NOW()`); err != nil {
			return errMap(err)
		}
		_, err := tx.Exec(ctx, `
INSERT INTO sso_pending_links (code_hash, provider_id, issuer, subject, user_id, session_ref, client_challenge, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			l.CodeHash, l.ProviderID, l.Issuer, l.Subject, l.UserID, l.SessionRef, l.ClientChallenge, l.ExpiresAt)
		return errMap(err)
	})
}

func (s *SSOStore) ConsumePendingLink(ctx context.Context, hash string) (sso.PendingLink, error) {
	var l sso.PendingLink
	err := s.pool.QueryRow(ctx, `
DELETE FROM sso_pending_links WHERE code_hash = $1
RETURNING code_hash, provider_id, issuer, subject, user_id, session_ref, client_challenge, expires_at`, hash).
		Scan(&l.CodeHash, &l.ProviderID, &l.Issuer, &l.Subject, &l.UserID, &l.SessionRef, &l.ClientChallenge, &l.ExpiresAt)
	return l, errMap(err)
}

func (s *SSOStore) CreateLinkTicket(ctx context.Context, t sso.LinkTicket) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM sso_link_tickets WHERE expires_at <= NOW()`); err != nil {
			return errMap(err)
		}
		_, err := tx.Exec(ctx, `
INSERT INTO sso_link_tickets (ticket_hash, provider_id, issuer, subject, user_id, client, client_challenge, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			t.TicketHash, t.ProviderID, t.Issuer, t.Subject, t.UserID, t.Client, t.ClientChallenge, t.ExpiresAt)
		return errMap(err)
	})
}

func (s *SSOStore) ConsumeLinkTicket(ctx context.Context, hash string) (sso.LinkTicket, error) {
	var t sso.LinkTicket
	err := s.pool.QueryRow(ctx, `
DELETE FROM sso_link_tickets WHERE ticket_hash = $1
RETURNING ticket_hash, provider_id, issuer, subject, user_id, client, client_challenge, expires_at`, hash).
		Scan(&t.TicketHash, &t.ProviderID, &t.Issuer, &t.Subject, &t.UserID, &t.Client, &t.ClientChallenge, &t.ExpiresAt)
	return t, errMap(err)
}

func (s *SSOStore) ListMappings(ctx context.Context, provider uuid.UUID) ([]sso.MappingRow, error) {
	rows, err := s.pool.Query(ctx, `
SELECT id, provider_id, claim, value, group_id, created_at FROM group_mappings WHERE provider_id = $1 ORDER BY created_at`, provider)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	var out []sso.MappingRow
	for rows.Next() {
		var m sso.MappingRow
		if err := rows.Scan(&m.ID, &m.ProviderID, &m.Claim, &m.Value, &m.GroupID, &m.CreatedAt); err != nil {
			return nil, errMap(err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SSOStore) CreateMapping(ctx context.Context, m sso.MappingRow) (sso.MappingRow, error) {
	err := s.pool.QueryRow(ctx, `
INSERT INTO group_mappings (provider_id, claim, value, group_id) VALUES ($1, $2, $3, $4)
RETURNING id, created_at`, m.ProviderID, m.Claim, m.Value, m.GroupID).Scan(&m.ID, &m.CreatedAt)
	return m, errMap(err)
}

func (s *SSOStore) DeleteMapping(ctx context.Context, provider, id uuid.UUID) (sso.MappingRow, error) {
	var m sso.MappingRow
	err := s.pool.QueryRow(ctx, `
DELETE FROM group_mappings WHERE id = $1 AND provider_id = $2
RETURNING id, provider_id, claim, value, group_id, created_at`, id, provider).
		Scan(&m.ID, &m.ProviderID, &m.Claim, &m.Value, &m.GroupID, &m.CreatedAt)
	return m, errMap(err)
}

// SyncGroups is §10.4 for one user and provider, in one transaction.
func (s *SSOStore) SyncGroups(ctx context.Context, user, provider uuid.UUID, want []uuid.UUID) (int, int, error) {
	added, removed := 0, 0
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		if want == nil {
			want = []uuid.UUID{}
		}
		// Rows of this user's mapped groups that the claim selects.
		tag, err := tx.Exec(ctx, `
INSERT INTO group_members (group_id, user_id, role, manual, idp_provider_id)
SELECT g, $1, 'member', FALSE, $2 FROM unnest($3::uuid[]) AS g
ON CONFLICT (group_id, user_id) DO NOTHING`, user, provider, want)
		if err != nil {
			return errMap(err)
		}
		added = int(tag.RowsAffected())
		// A manual row of a wanted group takes this provider's mark when
		// it has none (a row keeps one provider mark, v1).
		if _, err := tx.Exec(ctx, `
UPDATE group_members SET idp_provider_id = $2
 WHERE user_id = $1 AND group_id = ANY($3::uuid[]) AND idp_provider_id IS NULL`, user, provider, want); err != nil {
			return errMap(err)
		}
		// Rows marked by this provider that the claim no longer selects:
		// automatic rows go, manual rows lose the mark.
		tag, err = tx.Exec(ctx, `
DELETE FROM group_members
 WHERE user_id = $1 AND idp_provider_id = $2 AND NOT manual AND NOT (group_id = ANY($3::uuid[]))`, user, provider, want)
		if err != nil {
			return errMap(err)
		}
		removed = int(tag.RowsAffected())
		_, err = tx.Exec(ctx, `
UPDATE group_members SET idp_provider_id = NULL
 WHERE user_id = $1 AND idp_provider_id = $2 AND manual AND NOT (group_id = ANY($3::uuid[]))`, user, provider, want)
		return errMap(err)
	})
	return added, removed, err
}

// ClearMappingMarks settles a deleted mapping (§10.4): only when no
// other mapping of the provider targets the group.
func (s *SSOStore) ClearMappingMarks(ctx context.Context, provider, group uuid.UUID) error {
	return runTx(ctx, s.pool, func(tx pgx.Tx) error {
		var others bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM group_mappings WHERE provider_id = $1 AND group_id = $2)`, provider, group).Scan(&others); err != nil {
			return errMap(err)
		}
		if others {
			return nil
		}
		if _, err := tx.Exec(ctx, `DELETE FROM group_members WHERE group_id = $1 AND idp_provider_id = $2 AND NOT manual`, group, provider); err != nil {
			return errMap(err)
		}
		_, err := tx.Exec(ctx, `UPDATE group_members SET idp_provider_id = NULL WHERE group_id = $1 AND idp_provider_id = $2`, group, provider)
		return errMap(err)
	})
}

func (s *SSOStore) DeleteSessionsByRoot(ctx context.Context, method string) ([]uuid.UUID, error) {
	return NewSessionStore(s.pool.Pool).DeleteSessionsByRoot(ctx, method)
}

func (s *SSOStore) CountIdentities(ctx context.Context, provider uuid.UUID) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM external_identities WHERE provider_id = $1`, provider).Scan(&n)
	return n, errMap(err)
}

func (s *SSOStore) CountOnlySignIn(ctx context.Context, provider uuid.UUID) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
SELECT count(*) FROM users u
 WHERE NOT u.password_set
   AND EXISTS (SELECT 1 FROM external_identities e WHERE e.user_id = u.id AND e.provider_id = $1)
   AND NOT EXISTS (SELECT 1 FROM external_identities e WHERE e.user_id = u.id AND e.provider_id <> $1 AND e.confirmed_at IS NOT NULL)`, provider).Scan(&n)
	return n, errMap(err)
}

func (s *SSOStore) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT value FROM server_settings WHERE key = $1`, key).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, errMap(err)
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", false, nil
	}
	return v, true, nil
}

func settingsOf(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, keys []string) (map[string]string, error) {
	rows, err := q.Query(ctx, `SELECT key, value FROM server_settings WHERE key = ANY($1::text[])`, keys)
	if err != nil {
		return nil, errMap(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		var raw []byte
		if err := rows.Scan(&k, &raw); err != nil {
			return nil, err
		}
		if string(raw) != "null" && json.Unmarshal(raw, &v) == nil {
			out[k] = v
		}
	}
	return out, errMap(rows.Err())
}

func (s *SSOStore) GetSettings(ctx context.Context, keys []string) (map[string]string, error) {
	return settingsOf(ctx, s.pool, keys)
}

func (s *SSOStore) SetSetting(ctx context.Context, key, value string, by *uuid.UUID, keys []string,
	entry func(old map[string]string) (domain.AuditEntry, error)) (map[string]string, error) {
	var now map[string]string
	err := runTx(ctx, s.pool, func(tx pgx.Tx) error {
		// The advisory lock covers the first write, when there is no row
		// to lock yet; the row lock covers any other writer.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('server_settings:' || $1, 0))`, key); err != nil {
			return errMap(err)
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM server_settings WHERE key = $1 FOR UPDATE`, key); err != nil {
			return errMap(err)
		}
		old, err := settingsOf(ctx, tx, keys)
		if err != nil {
			return err
		}
		e, err := entry(old)
		if err != nil {
			return err
		}
		raw, _ := json.Marshal(value)
		if _, err := tx.Exec(ctx, `
INSERT INTO server_settings (key, value, updated_by, updated_at) VALUES ($1, $2, $3, NOW())
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = NOW()`, key, raw, by); err != nil {
			return errMap(err)
		}
		if err := insertAudit(ctx, tx, e); err != nil {
			return err
		}
		now = old
		now[key] = value
		return nil
	})
	if err != nil {
		return nil, err
	}
	return now, nil
}

func (s *SSOStore) AdminSessionAuthMethod(ctx context.Context, tokenID uuid.UUID) (string, error) {
	var m string
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(auth_method, '') FROM admin_tokens WHERE id = $1 AND kind = 'session'`, tokenID).Scan(&m)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return m, errMap(err)
}

func (s *SSOStore) SSOAdminsElsewhere(ctx context.Context, user uuid.UUID) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
SELECT count(DISTINCT u.id) FROM users u
  JOIN external_identities e ON e.user_id = u.id AND e.confirmed_at IS NOT NULL
  JOIN identity_providers p ON p.id = e.provider_id AND p.enabled
 WHERE u.id <> $1 AND u.disabled_at IS NULL
   AND (u.server_admin OR EXISTS (SELECT 1 FROM org_members o WHERE o.user_id = u.id AND o.role = 'owner'))`, user).Scan(&n)
	return n, errMap(err)
}

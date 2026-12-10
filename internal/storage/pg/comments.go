package pg

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// CommentStore is the comment verification ledger (note_comments,
// migration 0019; docs/SPEC-QUADRO-VIVO.md §10.2). It never stores
// comment text.
type CommentStore struct {
	pool *pgxpool.Pool
}

func NewCommentStore(pool *pgxpool.Pool) *CommentStore { return &CommentStore{pool: pool} }

const commentCols = `vault_id, note_id, comment_id, user_id, origin, created_at, edited_at, header_sha256, COALESCE(pseudonym, '')`

func scanComment(r pgx.Row) (domain.CommentLedgerRow, error) {
	var c domain.CommentLedgerRow
	err := r.Scan(&c.VaultID, &c.NoteID, &c.CommentID, &c.UserID, &c.Origin, &c.CreatedAt, &c.EditedAt, &c.HeaderSHA256, &c.Pseudonym)
	return c, err
}

func (s *CommentStore) query(ctx context.Context, q string, args ...any) ([]domain.CommentLedgerRow, error) {
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("comments: %w", errMap(err))
	}
	defer rows.Close()
	var out []domain.CommentLedgerRow
	for rows.Next() {
		c, err := scanComment(rows)
		if err != nil {
			return nil, fmt.Errorf("comments: scan: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CommentLedger lists a note's ledger rows.
func (s *CommentStore) CommentLedger(ctx context.Context, vaultID uuid.UUID, noteID string) ([]domain.CommentLedgerRow, error) {
	return s.query(ctx, `SELECT `+commentCols+` FROM note_comments WHERE vault_id = $1 AND note_id = $2`, vaultID, noteID)
}

// PutComment records a new comment (a reused id replaces the old row: the
// comment it named no longer exists).
func (s *CommentStore) PutComment(ctx context.Context, c domain.CommentLedgerRow) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO note_comments (vault_id, note_id, comment_id, user_id, origin, created_at, header_sha256)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (vault_id, note_id, comment_id) DO UPDATE SET user_id = EXCLUDED.user_id, origin = EXCLUDED.origin,
  created_at = EXCLUDED.created_at, edited_at = NULL, header_sha256 = EXCLUDED.header_sha256, pseudonym = NULL`,
		c.VaultID, c.NoteID, c.CommentID, c.UserID, c.Origin, c.CreatedAt, c.HeaderSHA256)
	if err != nil {
		return fmt.Errorf("comments: put: %w", errMap(err))
	}
	return nil
}

// EditComment stores the header of an edited comment.
func (s *CommentStore) EditComment(ctx context.Context, vaultID uuid.UUID, noteID, commentID, header string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE note_comments SET header_sha256 = $4, edited_at = $5
WHERE vault_id = $1 AND note_id = $2 AND comment_id = $3`, vaultID, noteID, commentID, header, at)
	if err != nil {
		return fmt.Errorf("comments: edit: %w", errMap(err))
	}
	return nil
}

// UserComments lists every ledger row of a user (account erasure).
func (s *CommentStore) UserComments(ctx context.Context, userID uuid.UUID) ([]domain.CommentLedgerRow, error) {
	return s.query(ctx, `SELECT `+commentCols+` FROM note_comments WHERE user_id = $1 ORDER BY vault_id, note_id, comment_id`, userID)
}

// VaultPseudonyms lists the pseudonyms already given in a book.
func (s *CommentStore) VaultPseudonyms(ctx context.Context, vaultID uuid.UUID) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT pseudonym FROM note_comments WHERE vault_id = $1 AND pseudonym IS NOT NULL`, vaultID)
	if err != nil {
		return nil, fmt.Errorf("comments: pseudonyms: %w", errMap(err))
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PseudonymiseComment detaches one row from its author: the pseudonym and
// the rewritten header's hash ("" keeps the stored hash: the header could
// not be rewritten).
func (s *CommentStore) PseudonymiseComment(ctx context.Context, vaultID uuid.UUID, noteID, commentID, pseudonym, header string) error {
	_, err := s.pool.Exec(ctx, `UPDATE note_comments SET user_id = NULL, pseudonym = $4,
  header_sha256 = CASE WHEN $5 = '' THEN header_sha256 ELSE $5 END
WHERE vault_id = $1 AND note_id = $2 AND comment_id = $3`, vaultID, noteID, commentID, pseudonym, header)
	if err != nil {
		return fmt.Errorf("comments: pseudonymise: %w", errMap(err))
	}
	return nil
}

// DetachCommentAuthor sets user_id NULL on every remaining row of a user.
func (s *CommentStore) DetachCommentAuthor(ctx context.Context, userID uuid.UUID) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE note_comments SET user_id = NULL WHERE user_id = $1`, userID)
	if err != nil {
		return 0, fmt.Errorf("comments: detach: %w", errMap(err))
	}
	return tag.RowsAffected(), nil
}

// MemberIDsByUsername resolves @mentions: the ids of the book's members
// (and its owner) among names.
func (s *CommentStore) MemberIDsByUsername(ctx context.Context, vaultID uuid.UUID, names []string) ([]uuid.UUID, error) {
	if len(names) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT u.id FROM users u
WHERE u.username = ANY($2) AND (
  EXISTS (SELECT 1 FROM vault_members m WHERE m.vault_id = $1 AND m.user_id = u.id)
  OR EXISTS (SELECT 1 FROM vaults v WHERE v.id = $1 AND v.owner_user_id = u.id))
ORDER BY u.id`, vaultID, names)
	if err != nil {
		return nil, fmt.Errorf("comments: mentions: %w", errMap(err))
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

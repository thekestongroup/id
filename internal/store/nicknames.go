package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Nickname: what someone calls another person, only for themselves.
type Nickname struct {
	UserID   string `json:"userId"`
	Nickname string `json:"nickname"`
}

// Nicknames: everyone ownerID has a nickname for.
func (s *Store) Nicknames(ctx context.Context, ownerID string) ([]Nickname, error) {
	rows, err := s.DB.Query(ctx, `SELECT target_id, nickname FROM nicknames WHERE owner_id = $1 ORDER BY updated_at`, ownerID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Nickname, error) {
		var n Nickname
		err := r.Scan(&n.UserID, &n.Nickname)
		return n, err
	})
}

// SetNickname sets ownerID's nickname for targetID ("": no nickname).
// ErrNotFound: there's no such person.
func (s *Store) SetNickname(ctx context.Context, ownerID, targetID, nickname string) error {
	if nickname == "" {
		_, err := s.DB.Exec(ctx, `DELETE FROM nicknames WHERE owner_id = $1 AND target_id = $2`, ownerID, targetID)
		return err
	}
	tag, err := s.DB.Exec(ctx, `INSERT INTO nicknames (owner_id, target_id, nickname)
		SELECT $1, id, $3 FROM users WHERE id = $2
		ON CONFLICT (owner_id, target_id) DO UPDATE SET nickname = EXCLUDED.nickname, updated_at = now()`,
		ownerID, targetID, nickname)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

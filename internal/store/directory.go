package store

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// DirectoryEntry is someone in an organisation's directory: who they are,
// for colleagues (in apps like Keston Social) to find them.
type DirectoryEntry struct {
	ID               string
	Name             string
	Email            string
	Handle           string
	PictureUpdatedAt *time.Time
}

// Directory lists an organisation's people for its members: active
// accounts only (not disabled or deleted ones, or Keston support
// accounts), by name. q matches a name, email, handle, or a nickname set by
// viewerID; limit and offset page.
func (s *Store) Directory(ctx context.Context, orgID, viewerID, q string, limit, offset int) ([]DirectoryEntry, error) {
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.TrimSpace(q)) + "%"
	rows, err := s.DB.Query(ctx, `
		SELECT id, name, email, handle, picture_updated_at FROM users
		WHERE organisation_id = $1 AND status = 'active' AND support_for IS NULL
			AND (name ILIKE $2 OR email ILIKE $2 OR handle ILIKE $2
				OR EXISTS (SELECT 1 FROM nicknames n
					WHERE n.owner_id = NULLIF($5, '')::uuid AND n.target_id = users.id AND n.nickname ILIKE $2))
		ORDER BY lower(name), email, id
		LIMIT $3 OFFSET $4`, orgID, like, limit, offset, viewerID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DirectoryEntry, error) {
		var d DirectoryEntry
		err := r.Scan(&d.ID, &d.Name, &d.Email, &d.Handle, &d.PictureUpdatedAt)
		return d, err
	})
}

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// LauncherEntry is something inside one of Keston's own apps that has its own
// place in the app launcher.
type LauncherEntry struct {
	ClientID string `json:"-"`
	ID       string `json:"-"`
	Label    string `json:"label"`
	Href     string `json:"href"`
	LogoURL  string `json:"logoUrl"`
}

// SetLauncherEntry adds or replaces one of an app's entries, for exactly
// these people. Any who aren't here (any more) are left out.
func (s *Store) SetLauncherEntry(ctx context.Context, e *LauncherEntry, people []string) error {
	return pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO launcher_entries (client_id, id, label, href, logo_url)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (client_id, id) DO UPDATE SET label = $3, href = $4, logo_url = $5`,
			e.ClientID, e.ID, e.Label, e.Href, e.LogoURL); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM launcher_entry_people
			WHERE client_id = $1 AND entry_id = $2 AND NOT user_id = ANY ($3::uuid[])`, e.ClientID, e.ID, people); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO launcher_entry_people (client_id, entry_id, user_id)
			SELECT $1, $2, id FROM users WHERE id = ANY ($3::uuid[]) ON CONFLICT DO NOTHING`, e.ClientID, e.ID, people)
		return err
	})
}

// DeleteLauncherEntry takes one of an app's entries out of the launcher.
func (s *Store) DeleteLauncherEntry(ctx context.Context, clientID, id string) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM launcher_entries WHERE client_id = $1 AND id = $2`, clientID, id)
	return err
}

// maxLauncherEntries is the most one person's launcher lists.
const maxLauncherEntries = 100

// LauncherEntries: the entries someone has in these apps, by name.
func (s *Store) LauncherEntries(ctx context.Context, userID string, clientIDs []string) ([]LauncherEntry, error) {
	rows, err := s.DB.Query(ctx, `SELECT e.client_id, e.id, e.label, e.href, e.logo_url
		FROM launcher_entry_people p JOIN launcher_entries e ON e.client_id = p.client_id AND e.id = p.entry_id
		WHERE p.user_id = $1 AND p.client_id = ANY ($2)
		ORDER BY lower(e.label), e.id LIMIT $3`, userID, clientIDs, maxLauncherEntries)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[LauncherEntry])
}

package store

import "context"

// AcceptedLegal: the versions of each document (legal.Terms, legal.Privacy)
// this person has agreed to.
func (s *Store) AcceptedLegal(ctx context.Context, userID string) (map[string][]string, error) {
	rows, err := s.DB.Query(ctx, `SELECT document, version FROM legal_acceptances WHERE user_id = $1`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var doc, version string
		if err := rows.Scan(&doc, &version); err != nil {
			return nil, err
		}
		out[doc] = append(out[doc], version)
	}
	return out, rows.Err()
}

// AcceptLegal records that they agreed to these versions (document →
// version), from this address.
func (s *Store) AcceptLegal(ctx context.Context, userID string, versions map[string]string, ip string) error {
	for doc, version := range versions {
		if _, err := s.DB.Exec(ctx, `
			INSERT INTO legal_acceptances (user_id, document, version, ip) VALUES ($1, $2, $3, $4)
			ON CONFLICT DO NOTHING`, userID, doc, version, ip); err != nil {
			return err
		}
	}
	return nil
}

package store

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ── Personal accounts and email codes ────────────────────────────────────
//
// Personal accounts belong to the hidden personal organisation (migration
// 0081). Creating one, and resetting its password, both start with a code
// sent by email (an email challenge).

const (
	ChallengeSignUp = "sign_up"
	ChallengeReset  = "reset"

	// How long a code works, and how long after it's entered the person has
	// to finish (choose their name and password).
	ChallengeTTL      = 15 * time.Minute
	ChallengeFinishBy = 30 * time.Minute
	// Wrong codes allowed before the challenge stops working.
	ChallengeAttempts = 5
)

var (
	ErrWrongCode       = errors.New("wrong code")
	ErrTooManyAttempts = errors.New("too many attempts")
	// The challenge is gone, used, expired or not verified yet.
	ErrChallengeExpired = errors.New("challenge expired")
)

type EmailChallenge struct {
	ID      string
	Purpose string
	Email   string
	UserID  *string
}

// codeHash ties the code to its challenge, so the same code in two
// challenges hashes differently.
func codeHash(id, code string) []byte {
	h := sha256.Sum256([]byte(id + ":" + code))
	return h[:]
}

// CreateEmailChallenge stores a new challenge for this code and returns its
// ID. userID is the account a reset is for (nil for sign-up, or a reset
// for an address with no personal account, when no email is sent).
func (s *Store) CreateEmailChallenge(ctx context.Context, purpose, email string, userID *string, code, ip string) (string, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO email_challenges (purpose, email, user_id, code_hash, ip, expires_at)
		VALUES ($1, $2, $3, '\x00', $4, now() + $5::interval) RETURNING id::text`,
		purpose, email, userID, ip, ChallengeTTL.String()).Scan(&id); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE email_challenges SET code_hash = $2 WHERE id = $1`, id, codeHash(id, code)); err != nil {
		return "", err
	}
	// Old ones go: expired an hour ago.
	_, _ = tx.Exec(ctx, `DELETE FROM email_challenges WHERE expires_at < now() - interval '1 hour'`)
	return id, tx.Commit(ctx)
}

// RecentChallenges counts challenges for this address (any purpose) since
// the given time, for rate limiting.
func (s *Store) RecentChallenges(ctx context.Context, email string, since time.Time) (int, error) {
	var n int
	err := s.DB.QueryRow(ctx, `SELECT count(*) FROM email_challenges WHERE lower(email) = lower($1) AND created_at > $2`,
		email, since).Scan(&n)
	return n, err
}

// VerifyEmailChallenge checks a code. Right: the challenge is verified and
// the person has ChallengeFinishBy to finish. Wrong: ErrWrongCode, and after
// ChallengeAttempts wrong codes ErrTooManyAttempts.
func (s *Store) VerifyEmailChallenge(ctx context.Context, id, purpose, code string) (*EmailChallenge, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var c EmailChallenge
	var hash []byte
	var attempts int
	var verified bool
	err = tx.QueryRow(ctx, `SELECT id::text, purpose, email, user_id::text, code_hash, attempts, verified_at IS NOT NULL
		FROM email_challenges WHERE id = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > now() FOR UPDATE`,
		id, purpose).Scan(&c.ID, &c.Purpose, &c.Email, &c.UserID, &hash, &attempts, &verified)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrChallengeExpired
	}
	if err != nil {
		return nil, err
	}
	if attempts >= ChallengeAttempts {
		return nil, ErrTooManyAttempts
	}
	if verified {
		return &c, nil // entered again (the page was reloaded)
	}
	if subtle.ConstantTimeCompare(hash, codeHash(c.ID, code)) != 1 {
		if _, err := tx.Exec(ctx, `UPDATE email_challenges SET attempts = attempts + 1 WHERE id = $1`, id); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		if attempts+1 >= ChallengeAttempts {
			return nil, ErrTooManyAttempts
		}
		return nil, ErrWrongCode
	}
	if _, err := tx.Exec(ctx, `UPDATE email_challenges SET verified_at = now(), expires_at = now() + $2::interval
		WHERE id = $1`, id, ChallengeFinishBy.String()); err != nil {
		return nil, err
	}
	return &c, tx.Commit(ctx)
}

// VerifiedChallenge is a verified, unused, unexpired challenge (the person
// is choosing their name and password).
func (s *Store) VerifiedChallenge(ctx context.Context, id, purpose string) (*EmailChallenge, error) {
	var c EmailChallenge
	err := s.DB.QueryRow(ctx, `SELECT id::text, purpose, email, user_id::text FROM email_challenges
		WHERE id = $1 AND purpose = $2 AND verified_at IS NOT NULL AND used_at IS NULL AND expires_at > now()`,
		id, purpose).Scan(&c.ID, &c.Purpose, &c.Email, &c.UserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrChallengeExpired
	}
	return &c, err
}

// useChallenge marks a verified challenge used, once.
func useChallenge(ctx context.Context, tx pgx.Tx, id, purpose string) (*EmailChallenge, error) {
	var c EmailChallenge
	err := tx.QueryRow(ctx, `UPDATE email_challenges SET used_at = now()
		WHERE id = $1 AND purpose = $2 AND verified_at IS NOT NULL AND used_at IS NULL AND expires_at > now()
		RETURNING id::text, purpose, email, user_id::text`, id, purpose).Scan(&c.ID, &c.Purpose, &c.Email, &c.UserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrChallengeExpired
	}
	return &c, err
}

// CreatePersonalAccount uses a verified sign-up challenge to create a
// personal account for its address. A unique violation means the address
// got an account meanwhile.
func (s *Store) CreatePersonalAccount(ctx context.Context, challengeID, name, handle, passwordHash string) (*User, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	c, err := useChallenge(ctx, tx, challengeID, ChallengeSignUp)
	if err != nil {
		return nil, err
	}
	var orgID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM organisations WHERE is_personal`).Scan(&orgID); err != nil {
		return nil, err
	}
	u, err := s.CreateUser(ctx, tx, NewUser{OrganisationID: orgID, Email: c.Email, Name: name, Role: "member",
		PasswordHash: passwordHash, Handle: handle})
	if err != nil {
		return nil, err
	}
	return u, tx.Commit(ctx)
}

// ResetPasswordWithChallenge uses a verified reset challenge to set its
// account's new password, signing it out everywhere (ResetPassword).
func (s *Store) ResetPasswordWithChallenge(ctx context.Context, challengeID, passwordHash string) (*User, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	c, err := useChallenge(ctx, tx, challengeID, ChallengeReset)
	if err != nil {
		return nil, err
	}
	if c.UserID == nil {
		return nil, ErrChallengeExpired
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	if err := s.ResetPassword(ctx, *c.UserID, passwordHash); err != nil {
		return nil, err
	}
	return s.UserByID(ctx, *c.UserID)
}

// IsPersonal: the account is a personal account.
func (s *Store) IsPersonal(ctx context.Context, u *User) bool {
	var ok bool
	_ = s.DB.QueryRow(ctx, `SELECT is_personal FROM organisations WHERE id = $1`, u.OrganisationID).Scan(&ok)
	return ok
}

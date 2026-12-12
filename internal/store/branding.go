package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type BrandingProfile struct {
	ID              string    `json:"id"`
	OrganisationID  string    `json:"organisationId"`
	Name            string    `json:"name"`
	IsDefault       bool      `json:"isDefault"`
	LogoURL         string    `json:"logoUrl"`
	AccentColor     string    `json:"accentColor"`
	BackgroundColor string    `json:"backgroundColor"`
	SignInTitle     string    `json:"signInTitle"`
	SignInSubtitle  string    `json:"signInSubtitle"`
	SupportURL      string    `json:"supportUrl"`
	Domains         []string  `json:"domains"`
	ClientIDs       []string  `json:"clientIds"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

const brandingColumns = `id::text, organisation_id::text, name, is_default, logo_url, accent_color,
	background_color, sign_in_title, sign_in_subtitle, support_url, domains, client_ids, created_at, updated_at`

func (s *Store) BrandingProfiles(ctx context.Context, orgID string) ([]BrandingProfile, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+brandingColumns+` FROM branding_profiles
		WHERE organisation_id = $1 ORDER BY is_default DESC, lower(name), created_at`, orgID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[BrandingProfile])
}

func (s *Store) SaveBrandingProfile(ctx context.Context, orgID string, p BrandingProfile) (*BrandingProfile, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if p.IsDefault {
		if _, err := tx.Exec(ctx, `UPDATE branding_profiles SET is_default = FALSE, updated_at = now()
			WHERE organisation_id = $1 AND id::text <> $2 AND is_default`, orgID, p.ID); err != nil {
			return nil, err
		}
	}
	var rows pgx.Rows
	if p.ID == "" {
		rows, err = tx.Query(ctx, `INSERT INTO branding_profiles (organisation_id, name, is_default, logo_url,
				accent_color, background_color, sign_in_title, sign_in_subtitle, support_url, domains, client_ids)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			RETURNING `+brandingColumns,
			orgID, p.Name, p.IsDefault, p.LogoURL, p.AccentColor, p.BackgroundColor, p.SignInTitle,
			p.SignInSubtitle, p.SupportURL, p.Domains, p.ClientIDs)
	} else {
		rows, err = tx.Query(ctx, `UPDATE branding_profiles SET name = $3, is_default = $4, logo_url = $5,
				accent_color = $6, background_color = $7, sign_in_title = $8, sign_in_subtitle = $9,
				support_url = $10, domains = $11, client_ids = $12, updated_at = now()
			WHERE organisation_id = $1 AND id::text = $2 RETURNING `+brandingColumns,
			orgID, p.ID, p.Name, p.IsDefault, p.LogoURL, p.AccentColor, p.BackgroundColor, p.SignInTitle,
			p.SignInSubtitle, p.SupportURL, p.Domains, p.ClientIDs)
	}
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[BrandingProfile])
	if err != nil {
		return nil, notFound(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) DeleteBrandingProfile(ctx context.Context, orgID, id string) error {
	tag, err := s.DB.Exec(ctx, `DELETE FROM branding_profiles WHERE organisation_id = $1 AND id::text = $2`, orgID, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func domainMatched(domains []string, domain string) bool {
	if domain == "" {
		return false
	}
	return slices.ContainsFunc(domains, func(d string) bool { return strings.EqualFold(d, domain) })
}

// SelectBrandingProfile chooses the highest-priority branding profile matching
// clientID and emailDomain, falling back to the organisation's default.
func SelectBrandingProfile(profiles []BrandingProfile, clientID, emailDomain string) *BrandingProfile {
	domain := strings.ToLower(strings.TrimSpace(emailDomain))
	matchClient := func(p BrandingProfile) bool { return clientID != "" && slices.Contains(p.ClientIDs, clientID) }
	matchDomain := func(p BrandingProfile) bool { return domainMatched(p.Domains, domain) }

	checks := []func(BrandingProfile) bool{
		func(p BrandingProfile) bool { return matchClient(p) && matchDomain(p) },
		func(p BrandingProfile) bool { return matchClient(p) && len(p.Domains) == 0 },
		func(p BrandingProfile) bool { return matchDomain(p) && len(p.ClientIDs) == 0 },
		func(p BrandingProfile) bool { return matchClient(p) || matchDomain(p) },
		func(p BrandingProfile) bool { return p.IsDefault },
	}
	for _, fn := range checks {
		for i := range profiles {
			if fn(profiles[i]) {
				return &profiles[i]
			}
		}
	}
	return nil
}

func (s *Store) ResolveBranding(ctx context.Context, orgID, clientID, emailDomain string) (*BrandingProfile, error) {
	if orgID == "" {
		return nil, nil
	}
	profiles, err := s.BrandingProfiles(ctx, orgID)
	if err != nil {
		return nil, err
	}
	return SelectBrandingProfile(profiles, clientID, emailDomain), nil
}

func (s *Store) ResolvePublicBranding(ctx context.Context, clientID, emailDomain string) (*BrandingProfile, error) {
	domain := strings.ToLower(strings.TrimSpace(emailDomain))
	var orgID string
	if domain != "" {
		if org, err := s.OrganisationByDomain(ctx, domain); err == nil {
			orgID = org.ID
		} else if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	if orgID == "" && clientID != "" {
		if c, err := s.ClientByID(ctx, clientID); err == nil && c.OrganisationID != nil {
			orgID = *c.OrganisationID
		} else if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	if orgID == "" {
		return nil, nil
	}
	return s.ResolveBranding(ctx, orgID, clientID, domain)
}

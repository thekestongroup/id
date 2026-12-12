package store

import (
	"context"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"
)

const (
	CAAllow          = "allow"
	CARequireMFA     = "require_mfa"
	CARequirePasskey = "require_passkey"
	CABlock          = "block"
)

type ConditionalAccessPolicy struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Enabled           bool     `json:"enabled"`
	Action            string   `json:"action"`
	Users             []string `json:"users"`
	Groups            []string `json:"groups"`
	Apps              []string `json:"apps"`
	IPRanges          []string `json:"ipRanges"`
	ExcludeIPRanges   []string `json:"excludeIpRanges"`
	MaxSessionMinutes *int     `json:"maxSessionMinutes,omitempty"`
}

const caColumns = `id::text, name, enabled, action, user_ids::text[], group_ids::text[], client_ids,
	ip_ranges::text[], exclude_ip_ranges::text[], max_session_minutes`

func (s *Store) ConditionalAccessPolicies(ctx context.Context, orgID string) ([]ConditionalAccessPolicy, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+caColumns+` FROM conditional_access_policies
		WHERE organisation_id = $1 ORDER BY position, created_at`, orgID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ConditionalAccessPolicy])
}

func (s *Store) SaveConditionalAccessPolicy(ctx context.Context, orgID string, p ConditionalAccessPolicy) (*ConditionalAccessPolicy, error) {
	var rows pgx.Rows
	var err error
	if p.ID == "" {
		rows, err = s.DB.Query(ctx, `INSERT INTO conditional_access_policies (organisation_id, name, position, enabled,
				action, user_ids, group_ids, client_ids, ip_ranges, exclude_ip_ranges, max_session_minutes)
			VALUES ($1, $2, coalesce((SELECT max(position) + 1 FROM conditional_access_policies WHERE organisation_id = $1), 1),
				$3, $4, $5::uuid[], $6::uuid[], $7, $8::cidr[], $9::cidr[], $10)
			RETURNING `+caColumns,
			orgID, p.Name, p.Enabled, p.Action, p.Users, p.Groups, p.Apps, p.IPRanges, p.ExcludeIPRanges, p.MaxSessionMinutes)
	} else {
		rows, err = s.DB.Query(ctx, `UPDATE conditional_access_policies SET name = $3, enabled = $4, action = $5,
				user_ids = $6::uuid[], group_ids = $7::uuid[], client_ids = $8, ip_ranges = $9::cidr[],
				exclude_ip_ranges = $10::cidr[], max_session_minutes = $11, updated_at = now()
			WHERE organisation_id = $1 AND id::text = $2 RETURNING `+caColumns,
			orgID, p.ID, p.Name, p.Enabled, p.Action, p.Users, p.Groups, p.Apps, p.IPRanges, p.ExcludeIPRanges, p.MaxSessionMinutes)
	}
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[ConditionalAccessPolicy])
	if err != nil {
		return nil, notFound(err)
	}
	return &out, nil
}

func (s *Store) DeleteConditionalAccessPolicy(ctx context.Context, orgID, id string) error {
	tag, err := s.DB.Exec(ctx, `DELETE FROM conditional_access_policies WHERE organisation_id = $1 AND id::text = $2`,
		orgID, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) OrderConditionalAccessPolicies(ctx context.Context, orgID string, ids []string) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for i, id := range ids {
		tag, err := tx.Exec(ctx, `UPDATE conditional_access_policies SET position = $3
			WHERE organisation_id = $1 AND id::text = $2`, orgID, id, i+1)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
	}
	return tx.Commit(ctx)
}

// Matches reports whether p applies to this user, groups and sign-in context.
func (p ConditionalAccessPolicy) Matches(userID string, userGroups []string, sc SignInContext) bool {
	if len(p.Apps) > 0 && (sc.ClientID == "" || !slices.Contains(p.Apps, sc.ClientID)) {
		return false
	}
	if !matchesPeople(p.Users, p.Groups, p.IPRanges, userID, userGroups, sc.IP) {
		return false
	}
	if len(p.ExcludeIPRanges) > 0 && sc.IP != "" {
		if ip, err := netip.ParseAddr(sc.IP); err == nil {
			ip = ip.Unmap()
			if slices.ContainsFunc(p.ExcludeIPRanges, func(c string) bool {
				prefix, err := netip.ParsePrefix(c)
				return err == nil && prefix.Contains(ip)
			}) {
				return false
			}
		}
	}
	return true
}

// EvaluateConditionalAccess returns the first enabled matching policy, or nil.
func EvaluateConditionalAccess(policies []ConditionalAccessPolicy, userID string, userGroups []string,
	sc SignInContext) *ConditionalAccessPolicy {
	for i := range policies {
		if policies[i].Enabled && policies[i].Matches(userID, userGroups, sc) {
			return &policies[i]
		}
	}
	return nil
}

func (s *Store) EvaluateConditionalAccessForUser(ctx context.Context, u *User,
	sc SignInContext) (*ConditionalAccessPolicy, error) {
	if u == nil || u.IsSupport() {
		return nil, nil
	}
	policies, err := s.ConditionalAccessPolicies(ctx, u.OrganisationID)
	if err != nil {
		return nil, err
	}
	if len(policies) == 0 {
		return nil, nil
	}
	groups, err := s.GroupIDsForUser(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	return EvaluateConditionalAccess(policies, u.ID, groups, sc), nil
}

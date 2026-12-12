package store

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// ── Keston Admin permissions ─────────────────────────────────────────────
//
// Given to groups: everyone in the group can do these in Keston Admin, in
// their own organisation. Global admins can do all of them (and a few
// things only they can: making global admins, support access, deleting
// the organisation).
//
// "Lower" users only: someone can change a user only if every permission
// that user has is one they have too (and only global admins can change
// global admins). Giving permissions works the same way: a group's
// permissions, and who's in it, can only be changed by someone who has
// every one of them.

type Permission struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

const (
	PermViewUsers     = "users.view"
	PermCreateUsers   = "users.create"
	PermEditUsers     = "users.edit"
	PermResetPassword = "users.reset_password"
	PermResetMFA      = "users.mfa"
	PermAccessPass    = "users.access_pass"
	PermUserStatus    = "users.status"
	PermDeleteUsers   = "users.delete"
	PermLicences      = "users.licences"
	PermGroups        = "groups.manage"
	PermAssign        = "permissions.assign"
	PermApps          = "apps.manage"
	PermPolicy        = "policy.manage"
	PermSettings      = "settings.manage"
	PermReports       = "reports.view"
)

// Permissions, in the order Keston Admin shows them.
var Permissions = []Permission{
	{PermViewUsers, "See users", "The list of users and their details."},
	{PermCreateUsers, "Add users", "New users, as members (not global admins)."},
	{PermEditUsers, "Edit users", "Names, usernames and profile pictures."},
	{PermResetPassword, "Reset passwords", "Set a new password, which also unlocks them and signs them out."},
	{PermResetMFA, "Turn off MFA", "For someone who's lost their authenticator or passkeys. Also removes their passkeys."},
	{PermAccessPass, "Issue access passes", "A temporary code to sign in without a password or MFA, e.g. after losing a phone."},
	{PermUserStatus, "Disable and enable users", "A disabled user can't sign in."},
	{PermDeleteUsers, "Delete users", "And restore them from Deleted users within 30 days."},
	{PermLicences, "Assign licences", "Which Keston products each user has, e.g. Keston Work."},
	{PermGroups, "Manage groups", "Create, rename and delete groups, and choose who's in them."},
	{PermAssign, "Give permissions", "Set a group's permissions, and who's in it, up to their own permissions."},
	{PermApps, "Set app access", "Which apps users have (Apps)."},
	{PermPolicy, "Set the password policy and MFA", "The rules for new passwords, and who must use MFA."},
	{PermSettings, "Change settings", "What users can change in their own profiles."},
	{PermReports, "See logs", "What admins did, and every sign-in, for the last year."},
}

// needsView: permissions that act on users, which need seeing them too.
var needsView = []string{PermCreateUsers, PermEditUsers, PermResetPassword, PermResetMFA, PermAccessPass, PermUserStatus,
	PermDeleteUsers, PermLicences, PermGroups, PermAssign}

// CleanPermissions keeps known permissions only, sorted, adding "See users"
// where another one needs it.
func CleanPermissions(in []string) []string {
	out := []string{}
	for _, p := range Permissions {
		if slices.Contains(in, p.ID) {
			out = append(out, p.ID)
		}
	}
	for _, p := range needsView {
		if slices.Contains(out, p) && !slices.Contains(out, PermViewUsers) {
			out = append(out, PermViewUsers)
		}
	}
	slices.Sort(out)
	return out
}

// Perms is a set of permissions.
type Perms map[string]bool

func (p Perms) Has(id string) bool { return p[id] }

// Covers: every one of these is in p.
func (p Perms) Covers(ids []string) bool {
	for _, id := range ids {
		if !p[id] {
			return false
		}
	}
	return true
}

func (p Perms) List() []string {
	out := []string{}
	for id := range p {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// PermissionsOf: what someone can do in Keston Admin, in their own
// organisation: everything for a global admin, otherwise what their admin
// roles and groups give them.
func (s *Store) PermissionsOf(ctx context.Context, u *User) (Perms, error) {
	out := Perms{}
	if u.Role == "global_admin" {
		for _, p := range Permissions {
			out[p.ID] = true
		}
		return out, nil
	}
	// Only their own organisation's groups: a guest's groups elsewhere give
	// nothing here (see PermissionsIn for that organisation).
	ids, err := s.groupPermissions(ctx, u.ID, u.OrganisationID)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		out[id] = true
	}
	roles, err := s.RolesOf(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	for _, id := range RolePermissions(roles) {
		out[id] = true
	}
	return out, nil
}

// groupPermissions: what someone's groups (including ancestor groups via nesting)
// in this organisation give them.
func (s *Store) groupPermissions(ctx context.Context, userID, orgID string) ([]string, error) {
	rows, err := s.DB.Query(ctx, `WITH RECURSIVE mg AS (
		SELECT m.group_id FROM group_members m
		JOIN groups g ON g.id = m.group_id
		WHERE m.user_id = $1 AND g.organisation_id = $2
		UNION
		SELECT gn.parent_group_id FROM group_nested gn
		JOIN mg ON mg.group_id = gn.child_group_id
		JOIN groups pg ON pg.id = gn.parent_group_id WHERE pg.organisation_id = $2
	) SELECT DISTINCT p.permission FROM group_permissions p JOIN mg ON mg.group_id = p.group_id`, userID, orgID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SetGroupAdminScopes replaces a group's scoped target groups. All target
// groups must belong to orgID.
func (s *Store) SetGroupAdminScopes(ctx context.Context, orgID, groupID string, targetGroupIDs []string) error {
	if len(targetGroupIDs) > 0 {
		var count int
		if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM groups WHERE organisation_id = $1 AND id = ANY($2::uuid[])`,
			orgID, targetGroupIDs).Scan(&count); err != nil {
			return err
		}
		if count != len(targetGroupIDs) {
			return ErrNotFound
		}
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM group_admin_scopes WHERE group_id = $1`, groupID); err != nil {
		return err
	}
	if len(targetGroupIDs) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO group_admin_scopes (group_id, target_group_id)
			SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING`, groupID, targetGroupIDs); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// AdminScopeGroups reports whether u has unscoped admin access in orgID, or
// the expanded set of group IDs (including nested descendants) u may manage
// when every permission-granting group u belongs to is group-scoped.
func (s *Store) AdminScopeGroups(ctx context.Context, u *User, orgID string) (unscoped bool, groupIDs []string, err error) {
	if u.PlatformAdmin || (u.Role == "global_admin" && u.OrganisationID == orgID) {
		return true, nil, nil
	}
	if u.OrganisationID == orgID {
		roles, err := s.RolesOf(ctx, u.ID)
		if err != nil {
			return false, nil, err
		}
		if len(roles) > 0 {
			return true, nil, nil
		}
	} else {
		g, err := s.GuestIn(ctx, u.ID, orgID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return false, nil, err
		}
		if err == nil && len(g.AdminRoles) > 0 {
			return true, nil, nil
		}
	}
	rows, err := s.DB.Query(ctx, `WITH RECURSIVE mg AS (
		SELECT m.group_id FROM group_members m
		JOIN groups g ON g.id = m.group_id
		WHERE m.user_id = $1 AND g.organisation_id = $2
		UNION
		SELECT gn.parent_group_id FROM group_nested gn
		JOIN mg ON mg.group_id = gn.child_group_id
		JOIN groups pg ON pg.id = gn.parent_group_id WHERE pg.organisation_id = $2
	), perm_groups AS (
		SELECT mg.group_id FROM mg
		WHERE EXISTS (SELECT 1 FROM group_permissions p WHERE p.group_id = mg.group_id)
	)
	SELECT pg.group_id::text, COALESCE(array_agg(s.target_group_id::text) FILTER (WHERE s.target_group_id IS NOT NULL), '{}')
	FROM perm_groups pg LEFT JOIN group_admin_scopes s ON s.group_id = pg.group_id
	GROUP BY pg.group_id`, u.ID, orgID)
	if err != nil {
		return false, nil, err
	}
	type row struct {
		groupID string
		targets []string
	}
	permGroups, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return false, nil, err
	}
	if len(permGroups) == 0 {
		return false, nil, nil
	}
	var roots []string
	for _, pg := range permGroups {
		if len(pg.targets) == 0 {
			return true, nil, nil
		}
		roots = append(roots, pg.targets...)
	}
	expRows, err := s.DB.Query(ctx, `WITH RECURSIVE sub AS (
		SELECT unnest($1::uuid[]) AS id
		UNION
		SELECT gn.child_group_id FROM group_nested gn JOIN sub s ON gn.parent_group_id = s.id
	) SELECT DISTINCT id::text FROM sub`, roots)
	if err != nil {
		return false, nil, err
	}
	expanded, err := pgx.CollectRows(expRows, pgx.RowTo[string])
	return false, expanded, err
}

// UserInAnyGroup checks direct or inherited membership in any of groupIDs.
func (s *Store) UserInAnyGroup(ctx context.Context, userID string, groupIDs []string) (bool, error) {
	if len(groupIDs) == 0 {
		return false, nil
	}
	var ok bool
	err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM group_members WHERE user_id = $1 AND group_id = ANY($2::uuid[]))`,
		userID, groupIDs).Scan(&ok)
	return ok, err
}

// SetGroupPermissions replaces a group's permissions.
func (s *Store) SetGroupPermissions(ctx context.Context, groupID string, perms []string) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM group_permissions WHERE group_id = $1`, groupID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO group_permissions (group_id, permission)
		SELECT $1, unnest($2::text[])`, groupID, perms); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// GroupsOf: the groups someone is in.
func (s *Store) GroupsOf(ctx context.Context, userID string) ([]Group, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+groupColumns+` FROM groups g
		WHERE g.id IN (SELECT group_id FROM group_members WHERE user_id = $1) ORDER BY lower(g.name)`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Group])
}

// PermissionsInOrganisation: every user's permissions there (global admins
// get them all), for checking a whole list at once.
func (s *Store) PermissionsInOrganisation(ctx context.Context, orgID string) (map[string]Perms, error) {
	rows, err := s.DB.Query(ctx, `WITH RECURSIVE mg AS (
		SELECT m.user_id, m.group_id FROM group_members m
		JOIN groups g ON g.id = m.group_id WHERE g.organisation_id = $1
		UNION
		SELECT mg.user_id, gn.parent_group_id FROM group_nested gn
		JOIN mg ON mg.group_id = gn.child_group_id
		JOIN groups pg ON pg.id = gn.parent_group_id WHERE pg.organisation_id = $1
	) SELECT DISTINCT mg.user_id::text, p.permission FROM group_permissions p
		JOIN mg ON mg.group_id = p.group_id`, orgID)
	if err != nil {
		return nil, err
	}
	out := map[string]Perms{}
	var userID, perm string
	_, err = pgx.ForEachRow(rows, []any{&userID, &perm}, func() error {
		if out[userID] == nil {
			out[userID] = Perms{}
		}
		out[userID][perm] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	roles, err := s.RolesInOrganisation(ctx, orgID)
	if err != nil {
		return nil, err
	}
	for userID, rs := range roles {
		if out[userID] == nil {
			out[userID] = Perms{}
		}
		for _, p := range RolePermissions(rs) {
			out[userID][p] = true
		}
	}
	return out, nil
}

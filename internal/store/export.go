package store

import (
	"context"
	"time"
)

const DataExportCooldown = 24 * time.Hour

// DataExportStatus reports when userID last exported their data and when the
// cooldown allows another export (nil when ready now).
func (s *Store) DataExportStatus(ctx context.Context, userID string) (lastAt *time.Time, nextAt *time.Time, err error) {
	err = s.DB.QueryRow(ctx, `SELECT last_data_export_at FROM users WHERE id = $1`, userID).Scan(&lastAt)
	if err != nil {
		return nil, nil, notFound(err)
	}
	if lastAt != nil {
		t := lastAt.Add(DataExportCooldown)
		if t.After(time.Now()) {
			nextAt = &t
		}
	}
	return lastAt, nextAt, nil
}

// ClaimDataExport atomically records a new export timestamp if the cooldown has
// elapsed. When ok is false, nextAt is when the next export becomes available.
func (s *Store) ClaimDataExport(ctx context.Context, userID string, cooldown time.Duration) (nextAt *time.Time, ok bool, err error) {
	var claimedAt time.Time
	err = s.DB.QueryRow(ctx, `UPDATE users
		SET last_data_export_at = now()
		WHERE id = $1 AND (last_data_export_at IS NULL OR last_data_export_at <= now() - make_interval(secs => $2))
		RETURNING last_data_export_at`, userID, cooldown.Seconds()).Scan(&claimedAt)
	if err == nil {
		next := claimedAt.Add(cooldown)
		return &next, true, nil
	}
	_, next, err2 := s.DataExportStatus(ctx, userID)
	if err2 != nil {
		return nil, false, err2
	}
	return next, false, nil
}

// UserDataExport returns a redacted self-service export of all data Keston ID
// holds for userID (excluding password hashes, MFA secrets, and token hashes).
func (s *Store) UserDataExport(ctx context.Context, userID string) (map[string]any, error) {
	u, err := s.UserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	prof, err := s.ProfileOf(ctx, userID)
	if err != nil {
		return nil, err
	}
	defs, err := s.AttributeDefs(ctx, u.OrganisationID)
	if err != nil {
		return nil, err
	}
	vals, err := s.AttributeValues(ctx, userID)
	if err != nil {
		return nil, err
	}
	attrs := []map[string]any{}
	for _, d := range defs {
		if v, ok := vals[d.Key]; ok {
			attrs = append(attrs, map[string]any{"key": d.Key, "label": d.Label, "value": v.JSON()})
		}
	}

	groupNames, err := s.GroupNamesForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	grants, err := s.GrantsForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	sessions, err := s.SessionsForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	sessionViews := make([]map[string]any, 0, len(sessions))
	for _, sess := range sessions {
		sessionViews = append(sessionViews, map[string]any{
			"userAgent":  sess.UserAgent,
			"ip":         sess.IP,
			"authTime":   sess.AuthTime,
			"createdAt":  sess.CreatedAt,
			"lastSeenAt": sess.LastSeenAt,
			"expiresAt":  sess.ExpiresAt,
		})
	}
	passkeys, err := s.PasskeysForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	passkeyViews := make([]map[string]any, 0, len(passkeys))
	for _, pk := range passkeys {
		passkeyViews = append(passkeyViews, map[string]any{
			"name":       pk.Name,
			"createdAt":  pk.CreatedAt,
			"lastUsedAt": pk.LastUsedAt,
		})
	}
	guests, err := s.GuestMembershipsOf(ctx, userID)
	if err != nil {
		return nil, err
	}
	nicknames, err := s.Nicknames(ctx, userID)
	if err != nil {
		return nil, err
	}

	legalRows, err := s.DB.Query(ctx, `SELECT document, version, accepted_at, ip
		FROM legal_acceptances WHERE user_id = $1 ORDER BY accepted_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer legalRows.Close()
	acceptances := []map[string]any{}
	for legalRows.Next() {
		var doc, ver, ip string
		var at time.Time
		if err := legalRows.Scan(&doc, &ver, &at, &ip); err != nil {
			return nil, err
		}
		acceptances = append(acceptances, map[string]any{
			"document": doc, "version": ver, "acceptedAt": at, "ip": ip,
		})
	}
	if err := legalRows.Err(); err != nil {
		return nil, err
	}

	signInRows, err := s.DB.Query(ctx, `SELECT method, client_id, success, reason, ip, user_agent, created_at
		FROM sign_in_log WHERE user_id = $1 ORDER BY id DESC LIMIT 500`, userID)
	if err != nil {
		return nil, err
	}
	defer signInRows.Close()
	signIns := []map[string]any{}
	for signInRows.Next() {
		var method, reason, ip, ua string
		var clientID *string
		var ok bool
		var at time.Time
		if err := signInRows.Scan(&method, &clientID, &ok, &reason, &ip, &ua, &at); err != nil {
			return nil, err
		}
		signIns = append(signIns, map[string]any{
			"method": method, "clientId": clientID, "success": ok, "reason": reason,
			"ip": ip, "userAgent": ua, "createdAt": at,
		})
	}
	if err := signInRows.Err(); err != nil {
		return nil, err
	}

	return map[string]any{
		"exportedAt": time.Now().UTC(),
		"account": map[string]any{
			"id":                u.ID,
			"name":              u.Name,
			"email":             u.Email,
			"handle":            u.Handle,
			"organisation":      u.Organisation,
			"role":              u.Role,
			"status":            u.Status,
			"mfaEnabled":        u.TOTPEnabled,
			"createdAt":         u.CreatedAt,
			"passwordChangedAt": u.PasswordChangedAt,
		},
		"workProfile":      prof,
		"customAttributes": attrs,
		"groups":           groupNames,
		"connectedApps":    grants,
		"activeSessions":   sessionViews,
		"passkeys":         passkeyViews,
		"guestMemberships": guests,
		"nicknames":        nicknames,
		"legalAcceptances": acceptances,
		"recentSignIns":    signIns,
	}, nil
}

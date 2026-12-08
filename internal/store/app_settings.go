package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ── App settings ─────────────────────────────────────────────────────────
//
// Each app declares its own settings (AppSettings), sending them with its
// client ID and secret, so neither Keston ID nor Keston Admin changes when an
// app adds one, and other publishers' apps can do the same. Two kinds:
//
//   - policies: who can do something. Per organisation: nobody, everyone,
//     or custom rules (like the MFA rules: in order, the first turned-on rule
//     that matches decides; no match: "everyone else").
//   - choices: one of a list of values (e.g. how long an edit is allowed
//     for), either on their own or belonging to a policy.
//
// Anything an organisation hasn't set is left out when resolving: the app
// uses its own default (the one it declared).

// LocalText: text in one or more languages ("en-GB", "es"…). Declared as a
// plain string, it's English.
type LocalText map[string]string

func (t *LocalText) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*t = LocalText{"en": s}
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return errors.New("text must be a string or an object of language: text")
	}
	*t = m
	return nil
}

// AppSettings: what an app declares.
type AppSettings struct {
	Policies []AppPolicyDecl `json:"policies"`
	Choices  []AppChoiceDecl `json:"choices"`
}

type AppPolicyDecl struct {
	Key         string    `json:"key"`
	Title       LocalText `json:"title"`
	Description LocalText `json:"description,omitempty"`
	// "Who can edit their messages": the question the modes answer.
	Question LocalText `json:"question"`
	// What a rule decides: "Can edit", "Can't edit".
	AllowLabel LocalText `json:"allowLabel"`
	DenyLabel  LocalText `json:"denyLabel"`
	// Allowed by default (everyone), or not (nobody).
	Default bool `json:"default"`
	// Choices that go with it (shown on its page).
	Choices []AppChoiceDecl `json:"choices,omitempty"`
}

type AppChoiceDecl struct {
	Key         string            `json:"key"`
	Title       LocalText         `json:"title"`
	Description LocalText         `json:"description,omitempty"`
	Options     []AppChoiceOption `json:"options"`
	Default     string            `json:"default"`
}

type AppChoiceOption struct {
	Value string    `json:"value"`
	Label LocalText `json:"label"`
}

var settingKey = regexp.MustCompile(`^[a-z][a-zA-Z0-9._-]{0,63}$`)

// Validate: what's wrong with a declaration, or nil.
func (s *AppSettings) Validate() error {
	if s.Policies == nil {
		s.Policies = []AppPolicyDecl{}
	}
	if s.Choices == nil {
		s.Choices = []AppChoiceDecl{}
	}
	seen := map[string]bool{}
	count := 0
	key := func(k string) error {
		if !settingKey.MatchString(k) {
			return fmt.Errorf("key %q: use letters, numbers, dots, dashes and underscores, starting with a lowercase letter (up to 64)", k)
		}
		if seen[k] {
			return fmt.Errorf("key %q is used twice", k)
		}
		seen[k] = true
		if count++; count > 100 {
			return errors.New("up to 100 settings")
		}
		return nil
	}
	text := func(where string, t LocalText, required bool) error {
		if required && len(t) == 0 {
			return fmt.Errorf("%s is required", where)
		}
		if len(t) > 50 {
			return fmt.Errorf("%s: up to 50 languages", where)
		}
		for lang, v := range t {
			if lang == "" || len(lang) > 35 || strings.TrimSpace(v) == "" || len(v) > 500 {
				return fmt.Errorf("%s: each language needs a code and up to 500 characters of text", where)
			}
		}
		return nil
	}
	choice := func(c *AppChoiceDecl) error {
		if err := key(c.Key); err != nil {
			return err
		}
		if err := text(c.Key+": title", c.Title, true); err != nil {
			return err
		}
		if err := text(c.Key+": description", c.Description, false); err != nil {
			return err
		}
		if len(c.Options) == 0 || len(c.Options) > 50 {
			return fmt.Errorf("%s: 1 to 50 options", c.Key)
		}
		values := map[string]bool{}
		for _, o := range c.Options {
			if o.Value == "" || len(o.Value) > 100 || values[o.Value] {
				return fmt.Errorf("%s: each option needs a different value (up to 100 characters)", c.Key)
			}
			values[o.Value] = true
			if err := text(c.Key+": option "+o.Value, o.Label, true); err != nil {
				return err
			}
		}
		if !values[c.Default] {
			return fmt.Errorf("%s: the default must be one of the options", c.Key)
		}
		return nil
	}
	for i := range s.Policies {
		p := &s.Policies[i]
		if err := key(p.Key); err != nil {
			return err
		}
		for _, t := range []struct {
			name     string
			v        LocalText
			required bool
		}{{"title", p.Title, true}, {"description", p.Description, false}, {"question", p.Question, true},
			{"allowLabel", p.AllowLabel, true}, {"denyLabel", p.DenyLabel, true}} {
			if err := text(p.Key+": "+t.name, t.v, t.required); err != nil {
				return err
			}
		}
		for j := range p.Choices {
			if err := choice(&p.Choices[j]); err != nil {
				return err
			}
		}
	}
	for i := range s.Choices {
		if err := choice(&s.Choices[i]); err != nil {
			return err
		}
	}
	return nil
}

// Policy: the declared policy with this key, or nil.
func (s *AppSettings) Policy(key string) *AppPolicyDecl {
	for i := range s.Policies {
		if s.Policies[i].Key == key {
			return &s.Policies[i]
		}
	}
	return nil
}

// Choice: the declared choice with this key (on its own or a policy's), or nil.
func (s *AppSettings) Choice(key string) *AppChoiceDecl {
	for i := range s.Choices {
		if s.Choices[i].Key == key {
			return &s.Choices[i]
		}
	}
	for i := range s.Policies {
		for j := range s.Policies[i].Choices {
			if s.Policies[i].Choices[j].Key == key {
				return &s.Policies[i].Choices[j]
			}
		}
	}
	return nil
}

// SetAppSettings stores what an app declares (replacing what it sent before).
func (s *Store) SetAppSettings(ctx context.Context, clientID string, decl *AppSettings) error {
	tag, err := s.DB.Exec(ctx, `UPDATE clients SET settings = $2, settings_updated_at = now() WHERE id = $1`,
		clientID, decl)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// AppSettingsFor: what an app has declared, and when; nil if nothing yet.
func (s *Store) AppSettingsFor(ctx context.Context, clientID string) (*AppSettings, *time.Time, error) {
	var decl *AppSettings
	var at *time.Time
	err := s.DB.QueryRow(ctx, `SELECT settings, settings_updated_at FROM clients WHERE id = $1`, clientID).Scan(&decl, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	return decl, at, err
}

// Policy modes.
const (
	PolicyNobody   = "nobody"
	PolicyEveryone = "everyone"
	PolicyCustom   = "custom"
)

// AppPolicyMode: how an organisation set a policy.
type AppPolicyMode struct {
	Mode         string `json:"mode"`
	EveryoneElse bool   `json:"everyoneElse"`
}

// AppSettingRule: one of a policy's custom rules.
type AppSettingRule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Allow    bool     `json:"allow"`
	Users    []string `json:"users"`
	Groups   []string `json:"groups"`
	IPRanges []string `json:"ipRanges"`
	// The policy it's for. Not in the API's JSON: the URL says which.
	PolicyKey string `json:"-"`
}

const appSettingRuleColumns = `id::text, name, enabled, allow, user_ids::text[], group_ids::text[], ip_ranges::text[], policy_key`

// AppPolicyModes: the organisation's modes for an app's policies, by key.
func (s *Store) AppPolicyModes(ctx context.Context, orgID, clientID string) (map[string]AppPolicyMode, error) {
	rows, err := s.DB.Query(ctx, `SELECT key, mode, everyone_else FROM app_setting_policies
		WHERE organisation_id = $1 AND client_id = $2`, orgID, clientID)
	if err != nil {
		return nil, err
	}
	out := map[string]AppPolicyMode{}
	var key string
	var m AppPolicyMode
	_, err = pgx.ForEachRow(rows, []any{&key, &m.Mode, &m.EveryoneElse}, func() error {
		out[key] = m
		return nil
	})
	return out, err
}

func (s *Store) SetAppPolicyMode(ctx context.Context, orgID, clientID, key string, m AppPolicyMode) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO app_setting_policies (organisation_id, client_id, key, mode, everyone_else)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (organisation_id, client_id, key) DO UPDATE SET mode = $4, everyone_else = $5, updated_at = now()`,
		orgID, clientID, key, m.Mode, m.EveryoneElse)
	return err
}

// AppSettingRules: all the organisation's rules for an app, by policy, in order.
func (s *Store) AppSettingRules(ctx context.Context, orgID, clientID string) (map[string][]AppSettingRule, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+appSettingRuleColumns+` FROM app_setting_rules
		WHERE organisation_id = $1 AND client_id = $2 ORDER BY policy_key, position, created_at`, orgID, clientID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[AppSettingRule])
	out := map[string][]AppSettingRule{}
	for _, r := range list {
		out[r.PolicyKey] = append(out[r.PolicyKey], r)
	}
	return out, err
}

// SaveAppSettingRule creates (no ID) or updates a policy's rule; new ones go last.
func (s *Store) SaveAppSettingRule(ctx context.Context, orgID, clientID string, r AppSettingRule) (*AppSettingRule, error) {
	var rows pgx.Rows
	var err error
	if r.ID == "" {
		rows, err = s.DB.Query(ctx, `INSERT INTO app_setting_rules (organisation_id, client_id, policy_key, name, position,
				enabled, allow, user_ids, group_ids, ip_ranges)
			VALUES ($1, $2, $3, $4, coalesce((SELECT max(position) + 1 FROM app_setting_rules
				WHERE organisation_id = $1 AND client_id = $2 AND policy_key = $3), 1),
				$5, $6, $7::uuid[], $8::uuid[], $9::cidr[])
			RETURNING `+appSettingRuleColumns,
			orgID, clientID, r.PolicyKey, r.Name, r.Enabled, r.Allow, r.Users, r.Groups, r.IPRanges)
	} else {
		rows, err = s.DB.Query(ctx, `UPDATE app_setting_rules SET name = $5, enabled = $6, allow = $7,
				user_ids = $8::uuid[], group_ids = $9::uuid[], ip_ranges = $10::cidr[], updated_at = now()
			WHERE organisation_id = $1 AND client_id = $2 AND policy_key = $3 AND id::text = $4
			RETURNING `+appSettingRuleColumns,
			orgID, clientID, r.PolicyKey, r.ID, r.Name, r.Enabled, r.Allow, r.Users, r.Groups, r.IPRanges)
	}
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[AppSettingRule])
	if err != nil {
		return nil, notFound(err)
	}
	return &out, nil
}

// DeleteAppSettingRule removes a policy's rule, returning it.
func (s *Store) DeleteAppSettingRule(ctx context.Context, orgID, clientID, key, id string) (*AppSettingRule, error) {
	rows, err := s.DB.Query(ctx, `DELETE FROM app_setting_rules
		WHERE organisation_id = $1 AND client_id = $2 AND policy_key = $3 AND id::text = $4
		RETURNING `+appSettingRuleColumns, orgID, clientID, key, id)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[AppSettingRule])
	if err != nil {
		return nil, notFound(err)
	}
	return &out, nil
}

// OrderAppSettingRules puts a policy's rules in this order (every rule's ID, once).
func (s *Store) OrderAppSettingRules(ctx context.Context, orgID, clientID, key string, ids []string) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM app_setting_rules
		WHERE organisation_id = $1 AND client_id = $2 AND policy_key = $3`, orgID, clientID, key).Scan(&count); err != nil {
		return err
	}
	if count != len(ids) {
		return ErrNotFound
	}
	for i, id := range ids {
		tag, err := tx.Exec(ctx, `UPDATE app_setting_rules SET position = $5
			WHERE organisation_id = $1 AND client_id = $2 AND policy_key = $3 AND id::text = $4`,
			orgID, clientID, key, id, i+1)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
	}
	return tx.Commit(ctx)
}

// AppSettingValues: the organisation's choices for an app, by key.
func (s *Store) AppSettingValues(ctx context.Context, orgID, clientID string) (map[string]string, error) {
	rows, err := s.DB.Query(ctx, `SELECT key, value FROM app_setting_values
		WHERE organisation_id = $1 AND client_id = $2`, orgID, clientID)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	var k, v string
	_, err = pgx.ForEachRow(rows, []any{&k, &v}, func() error {
		out[k] = v
		return nil
	})
	return out, err
}

func (s *Store) SetAppSettingValue(ctx context.Context, orgID, clientID, key, value string) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO app_setting_values (organisation_id, client_id, key, value)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (organisation_id, client_id, key) DO UPDATE SET value = $4, updated_at = now()`,
		orgID, clientID, key, value)
	return err
}

// ResolvedAppSettings: one person's answers, for the app. Anything the
// organisation hasn't set is left out (the app's default applies).
type ResolvedAppSettings struct {
	Policies map[string]bool   `json:"policies"`
	Choices  map[string]string `json:"choices"`
}

// ResolveAppSettings: a user's answers in an organisation (in these groups,
// signed in from ip, which may be unknown).
func (s *Store) ResolveAppSettings(ctx context.Context, orgID, clientID, userID string, groups []string, ip string) (*ResolvedAppSettings, error) {
	out := &ResolvedAppSettings{Policies: map[string]bool{}, Choices: map[string]string{}}
	modes, err := s.AppPolicyModes(ctx, orgID, clientID)
	if err != nil {
		return nil, err
	}
	var rules map[string][]AppSettingRule
	for key, m := range modes {
		switch m.Mode {
		case PolicyNobody:
			out.Policies[key] = false
		case PolicyEveryone:
			out.Policies[key] = true
		case PolicyCustom:
			if rules == nil {
				if rules, err = s.AppSettingRules(ctx, orgID, clientID); err != nil {
					return nil, err
				}
			}
			out.Policies[key] = ResolvePolicy(m.EveryoneElse, rules[key], userID, groups, ip)
		}
	}
	if out.Choices, err = s.AppSettingValues(ctx, orgID, clientID); err != nil {
		return nil, err
	}
	return out, nil
}

// ResolvePolicy: the first turned-on rule that matches decides; no match
// gives everyoneElse.
func ResolvePolicy(everyoneElse bool, rules []AppSettingRule, userID string, groups []string, ip string) bool {
	for _, r := range rules {
		if r.Enabled && matchesPeople(r.Users, r.Groups, r.IPRanges, userID, groups, ip) {
			return r.Allow
		}
	}
	return everyoneElse
}

-- App settings (Keston Admin → Apps → an app → Settings): each app declares
-- its own policies (who can do something) and choices, sent with its client
-- ID and secret (PUT /v1/app/settings), so Keston ID and Keston Admin never
-- need changing when an app adds one. Organisations set them; Keston ID
-- works out each person's answers (GET /v1/me/app-settings).
ALTER TABLE clients
    ADD COLUMN settings            JSONB,
    ADD COLUMN settings_updated_at TIMESTAMPTZ;

-- A policy's mode for an organisation. No row: the app's default.
-- 'custom': the rules (app_setting_rules), in order; the first turned-on one
-- that matches decides; no match: everyone_else.
CREATE TABLE app_setting_policies (
    organisation_id UUID NOT NULL REFERENCES organisations (id) ON DELETE CASCADE,
    client_id       TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    key             TEXT NOT NULL,
    mode            TEXT NOT NULL CHECK (mode IN ('nobody', 'everyone', 'custom')),
    everyone_else   BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organisation_id, client_id, key)
);

-- Like mfa_rules and app_rules: users, groups, IP addresses (any one value
-- of each; empty matches anyone).
CREATE TABLE app_setting_rules (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisations (id) ON DELETE CASCADE,
    client_id       TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    policy_key      TEXT NOT NULL,
    name            TEXT NOT NULL,
    position        INT NOT NULL,
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    allow           BOOLEAN NOT NULL,
    user_ids        UUID[] NOT NULL DEFAULT '{}',
    group_ids       UUID[] NOT NULL DEFAULT '{}',
    ip_ranges       CIDR[] NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX app_setting_rules_policy ON app_setting_rules (organisation_id, client_id, policy_key, position);

-- A choice's value for an organisation. No row: the app's default.
CREATE TABLE app_setting_values (
    organisation_id UUID NOT NULL REFERENCES organisations (id) ON DELETE CASCADE,
    client_id       TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    key             TEXT NOT NULL,
    value           TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organisation_id, client_id, key)
);

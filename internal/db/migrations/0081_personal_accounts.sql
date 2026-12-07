-- Personal accounts: people who sign up themselves, not through an
-- organisation. Like Microsoft's personal accounts (which sit in a hidden
-- "consumers" tenant), they all belong to one built-in, hidden organisation.
-- It has no name (personal accounts show no organisation), no domain of its
-- own, no admins, and never appears in Keston Admin. Its people can be guests
-- in organisations that invite them.
ALTER TABLE organisations ADD COLUMN is_personal BOOLEAN NOT NULL DEFAULT FALSE;
CREATE UNIQUE INDEX organisations_one_personal ON organisations (is_personal) WHERE is_personal;

INSERT INTO organisations (name, domain, is_personal, verified_at, allow_guests)
VALUES ('', 'personal.invalid', TRUE, now(), TRUE);

-- Codes sent by email: confirming an address while creating a personal
-- account, and resetting a personal account's password. Only a hash of the
-- code is kept; a challenge allows 5 wrong tries and lasts 15 minutes.
CREATE TABLE email_challenges (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    purpose     TEXT NOT NULL CHECK (purpose IN ('sign_up', 'reset')),
    email       TEXT NOT NULL,
    -- The account a reset is for (NULL for sign-up, and for a reset asked
    -- for an address with no personal account: nothing is sent then, but
    -- the page behaves the same).
    user_id     UUID REFERENCES users (id) ON DELETE CASCADE,
    code_hash   BYTEA NOT NULL,
    attempts    INT NOT NULL DEFAULT 0,
    verified_at TIMESTAMPTZ,
    used_at     TIMESTAMPTZ,
    ip          TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX email_challenges_email ON email_challenges (lower(email), created_at);
CREATE INDEX email_challenges_expires ON email_challenges (expires_at);

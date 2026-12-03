-- Who agreed to which version of The Keston Group's terms and privacy policy
-- (legal.TermsUpdated / PrivacyUpdated), and when. Kept as history: a new
-- row for each version someone agrees to. Keston ID asks again when the
-- current version has no row for them.
CREATE TABLE legal_acceptances (
    user_id     UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    document    TEXT        NOT NULL CHECK (document IN ('terms', 'privacy')),
    version     TEXT        NOT NULL,
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ip          TEXT        NOT NULL DEFAULT '',
    PRIMARY KEY (user_id, document, version)
);

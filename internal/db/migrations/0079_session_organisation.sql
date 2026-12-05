-- The organisation a session is using, chosen in the account chooser: one
-- the person is a guest in. NULL: their own (home) organisation. Apps read
-- it from /v1/me (activeOrganisation), e.g. Keston Admin opens it.
ALTER TABLE sessions ADD COLUMN organisation_id UUID REFERENCES organisations (id) ON DELETE SET NULL;

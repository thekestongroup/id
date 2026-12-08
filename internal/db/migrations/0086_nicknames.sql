-- Nicknames: what someone calls the people they know, only for themselves
-- ("Mum", "Bob from accounts"). Set in any Keston app (Keston Social first),
-- and shown in place of the person's name wherever Keston shows them that
-- person: every app, and in time Keston's emails too.
CREATE TABLE nicknames (
    owner_id   UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    target_id  UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    nickname   TEXT NOT NULL CHECK (length(nickname) BETWEEN 1 AND 64),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (owner_id, target_id),
    CHECK (owner_id <> target_id)
);

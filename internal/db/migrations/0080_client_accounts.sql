-- Which accounts an app takes: organisation accounts, personal accounts, or
-- any. Keston ID's account chooser only offers what the app takes (and asks
-- which organisation only when two or more of them are left). An
-- organisation's own apps only ever take its people.
ALTER TABLE clients ADD COLUMN accounts TEXT NOT NULL DEFAULT 'any'
    CHECK (accounts IN ('any', 'organisation', 'personal'));
UPDATE clients SET accounts = 'organisation' WHERE id = 'admin';

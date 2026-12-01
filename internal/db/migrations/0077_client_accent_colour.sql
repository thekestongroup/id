-- An app's accent colour, e.g. #2448FF: Keston ID's sign-in pages use it for
-- their buttons when the app sent people there (with the app's logo at the
-- top). Empty: Keston's own colour. Only colours that white button text can
-- be read on (4.5:1) are accepted; see adminapi.accentColour.
ALTER TABLE clients ADD COLUMN accent_color TEXT NOT NULL DEFAULT '';

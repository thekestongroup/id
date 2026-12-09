-- Usernames are shown to everyone, so they mustn't give away someone's email
-- address. New accounts get a random one (user and seven digits) instead of
-- one made from their email, and choose their own; everyone given one from
-- their email gets a random one now (and can choose their own in Keston ID
-- → Account). Matches profile.HandleIsEmail.

-- A free random username: user1234567.
CREATE FUNCTION random_handle() RETURNS TEXT
LANGUAGE plpgsql AS $$
DECLARE candidate TEXT;
BEGIN
    LOOP
        candidate := 'user' || lpad(floor(random() * 10000000)::int::text, 7, '0');
        IF NOT EXISTS (SELECT 1 FROM users WHERE handle = candidate) THEN
            RETURN candidate;
        END IF;
    END LOOP;
END
$$;

CREATE OR REPLACE FUNCTION users_default_handle() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.handle IS NULL THEN
        NEW.handle := random_handle();
    END IF;
    RETURN NEW;
END
$$;

DROP FUNCTION free_handle(TEXT);

-- The part before the @ (or the username), letters and numbers only,
-- without a number on the end.
CREATE FUNCTION pg_temp.stem(s TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE AS $$
    SELECT regexp_replace(regexp_replace(lower(split_part(s, '@', 1)), '[^a-z0-9]', '', 'g'), '[0-9]+$', '')
$$;

DO $$
DECLARE r RECORD;
BEGIN
    FOR r IN SELECT id FROM users
        WHERE length(regexp_replace(lower(split_part(email, '@', 1)), '[^a-z0-9]', '', 'g')) >= 3
          AND pg_temp.stem(handle) = pg_temp.stem(email)
        ORDER BY created_at, id
    LOOP
        UPDATE users SET handle = random_handle(), updated_at = now() WHERE id = r.id;
    END LOOP;
END
$$;

-- Usernames: one per account, the same in every Keston app (@ben in Keston
-- Social's mentions, and on profiles). Unique across all of Keston, not just
-- an organisation, so one could later become an email address
-- (handle@keston.co). Not the same thing as an organisation's usernames, the
-- part of a work email before the @.
--
-- Lowercase letters, numbers and underscores, 3 to 30 of them. Everyone gets
-- one from their email (made unique with a number), and can change it in
-- Keston ID → Account.
ALTER TABLE users ADD COLUMN handle TEXT;

-- A free username from an email: the part before the @, tidied up, then
-- with 2, 3, … on the end until it's free.
CREATE FUNCTION free_handle(email TEXT) RETURNS TEXT
LANGUAGE plpgsql AS $$
DECLARE
    base TEXT := left(regexp_replace(lower(split_part(email, '@', 1)), '[^a-z0-9_]', '', 'g'), 26);
    candidate TEXT;
    n INT := 1;
BEGIN
    IF length(base) < 3 THEN
        base := left(base || 'user', 26);
    END IF;
    candidate := base;
    WHILE EXISTS (SELECT 1 FROM users WHERE handle = candidate) LOOP
        n := n + 1;
        candidate := base || n;
    END LOOP;
    RETURN candidate;
END
$$;

-- Everyone there already, oldest accounts first (they get the plain ones).
DO $$
DECLARE r RECORD;
BEGIN
    FOR r IN SELECT id, email FROM users ORDER BY created_at, id LOOP
        UPDATE users SET handle = free_handle(r.email) WHERE id = r.id;
    END LOOP;
END
$$;

ALTER TABLE users
    ALTER COLUMN handle SET NOT NULL,
    ADD CONSTRAINT users_handle_format CHECK (handle ~ '^[a-z0-9_]{3,30}$');
CREATE UNIQUE INDEX users_handle ON users (handle);

-- New accounts, however they're made (sign-up, Keston Admin, SCIM, SSO).
CREATE FUNCTION users_default_handle() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.handle IS NULL THEN
        NEW.handle := free_handle(NEW.email);
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER users_default_handle BEFORE INSERT ON users
    FOR EACH ROW EXECUTE FUNCTION users_default_handle();

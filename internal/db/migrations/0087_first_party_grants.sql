-- Keston's own apps skip the "allow this app" prompt, and until now that
-- meant no grant was kept, so they were missing from people's launchers
-- (which list the apps they use) and Connected apps. Grants are recorded for
-- them now; this adds them for anyone who has signed in to one (a token, or
-- a successful sign-in in the log). Keston Admin is left out: it's listed
-- for anyone with something to manage.
INSERT INTO grants (user_id, client_id, scopes, granted_at)
SELECT u.user_id, u.client_id, ARRAY['openid'], min(u.at)
FROM (
    SELECT user_id, client_id, created_at AS at FROM refresh_tokens
    UNION ALL
    SELECT user_id, client_id, created_at FROM access_tokens
    UNION ALL
    SELECT user_id, client_id, created_at FROM sign_in_log
    WHERE success AND user_id IS NOT NULL AND client_id IS NOT NULL
) u
JOIN clients c ON c.id = u.client_id
JOIN users ON users.id = u.user_id
WHERE c.skip_consent AND c.id <> 'admin'
GROUP BY u.user_id, u.client_id
ON CONFLICT (user_id, client_id) DO NOTHING;

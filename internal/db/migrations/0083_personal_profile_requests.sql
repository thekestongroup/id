-- Personal accounts aren't run by an organisation.
--
-- They can change their own name and picture (profile_editing defaulted to
-- nothing). Not their email: it's their own address, outside Keston. And no
-- work details: they don't work for anyone here.
UPDATE organisations SET profile_editing = '{"name": true, "picture": true}' WHERE is_personal;

-- No organisation to ask for apps, so no requests.
INSERT INTO app_request_settings (organisation_id, enabled)
SELECT id, FALSE FROM organisations WHERE is_personal
ON CONFLICT (organisation_id) DO UPDATE SET enabled = FALSE, updated_at = now();

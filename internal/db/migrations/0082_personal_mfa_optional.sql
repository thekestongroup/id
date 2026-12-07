-- MFA is optional for personal accounts. The personal organisation took
-- mfa_mode's default ('required', with a 7-day grace period) when 0081
-- created it; nobody manages its settings, so turn it off. Instead,
-- creating an account suggests MFA once (sessions.mfa_suggested), and they
-- can skip it.
UPDATE organisations SET mfa_mode = 'off' WHERE is_personal;

-- This session started by creating a personal account: offer to set up MFA
-- (skippable) before going on.
ALTER TABLE sessions ADD COLUMN mfa_suggested BOOLEAN NOT NULL DEFAULT FALSE;

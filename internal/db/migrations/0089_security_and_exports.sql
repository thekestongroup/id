ALTER TABLE users ADD COLUMN IF NOT EXISTS last_data_export_at TIMESTAMPTZ;

ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS family_id UUID NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS used_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS refresh_tokens_family ON refresh_tokens (family_id);

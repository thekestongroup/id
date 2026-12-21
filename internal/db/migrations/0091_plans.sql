-- Plans (specs/wave-3/plans-and-billing.md). Recorded only: nothing here
-- changes what anyone can do until enforcement is switched on (a later
-- migration).
--
-- Three kinds of plan:
--   personal:     a personal account's plan (Free, Keston Premium)
--   organisation: an organisation's plan (Free, Basic, Business, Enterprise,
--                 Education), for organisation features
--   licence:      a person's app licence in an organisation (Keston Apps,
--                 Keston Apps Premium), for apps and limits
CREATE TABLE plans (
    id                 TEXT PRIMARY KEY CHECK (id ~ '^[a-z][a-z0-9_]{1,39}$'),
    kind               TEXT NOT NULL CHECK (kind IN ('personal', 'organisation', 'licence')),
    name               TEXT NOT NULL,
    -- Higher wins when several grants are active.
    rank               INTEGER NOT NULL,
    -- The plan everyone of its kind has without a grant.
    is_default         BOOLEAN NOT NULL DEFAULT FALSE,
    -- Organisation plans: what they switch on.
    features           TEXT[] NOT NULL DEFAULT '{}',
    -- Personal and licence plans: the numbers apps apply (bytes, minutes;
    -- absent = no limit).
    limits             JSONB NOT NULL DEFAULT '{}',
    -- Prices in pence: a month and a year (NULL: not sold that way).
    -- Organisation plans: per person a month, worked out on the month's
    -- average head count, rounded up to the nearest pound.
    month_pence        INTEGER CHECK (month_pence >= 0),
    year_pence         INTEGER CHECK (year_pence >= 0),
    retired_at         TIMESTAMPTZ
);
-- One default per kind (licence plans have none: no licence is the default).
CREATE UNIQUE INDEX plans_one_default ON plans (kind) WHERE is_default;

INSERT INTO plans (id, kind, name, rank, is_default, features, limits, month_pence, year_pence) VALUES
  ('personal_free',    'personal', 'Free',            0, TRUE,  '{}',
     '{"videoMinutes": 10, "videoBytes": 1073741824, "videoHeight": 1080, "attachmentBytes": 16777216, "storageBytes": 5368709120}', NULL, NULL),
  ('personal_premium', 'personal', 'Keston Premium', 10, FALSE, '{}',
     '{"videoMinutes": 60, "videoBytes": 4294967296, "videoHeight": 1440, "attachmentBytes": 67108864, "storageBytes": 107374182400}', 499, 4999),
  ('org_free',       'organisation', 'Free',        0, TRUE,  '{}', '{}', NULL, NULL),
  ('org_basic',      'organisation', 'Basic',      10, FALSE, '{branding,domains,groups,guests}', '{}', 10, NULL),
  ('org_business',   'organisation', 'Business',   20, FALSE,
     '{branding,domains,groups,guests,conditional_access,conditional_mfa,security_alerts}', '{}', 50, NULL),
  ('org_enterprise', 'organisation', 'Enterprise', 30, FALSE,
     '{branding,domains,groups,guests,conditional_access,conditional_mfa,security_alerts,saml_apps,scim,priority_support}', '{}', 100, NULL),
  ('org_education',  'organisation', 'Education',  30, FALSE,
     '{branding,domains,groups,guests,conditional_access,conditional_mfa,security_alerts,saml_apps,scim,priority_support}', '{}', 10, NULL),
  ('apps',         'licence', 'Keston Apps',          10, FALSE, '{}',
     '{"videoMinutes": 10, "videoBytes": 1073741824, "videoHeight": 1080, "attachmentBytes": 16777216, "storageBytes": 5368709120}', 199, 1999),
  ('apps_premium', 'licence', 'Keston Apps Premium',  20, FALSE, '{}',
     '{"videoMinutes": 60, "videoBytes": 4294967296, "videoHeight": 1440, "attachmentBytes": 67108864, "storageBytes": 107374182400}', 499, 4999);

-- Who has what, and why. A personal plan is granted to a person (a personal
-- account); an organisation plan or app licences to an organisation. Several
-- can be active; the highest rank wins.
CREATE TABLE plan_grants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID REFERENCES users (id) ON DELETE CASCADE,
    organisation_id UUID REFERENCES organisations (id) ON DELETE CASCADE,
    plan_id         TEXT NOT NULL REFERENCES plans (id),
    -- Licence grants: how many people (NULL: everyone in the organisation).
    seats           INTEGER CHECK (seats IS NULL OR seats >= 0),
    -- stripe | promo_code | promotion | support
    source          TEXT NOT NULL CHECK (source IN ('stripe', 'promo_code', 'promotion', 'support')),
    source_id       TEXT,
    starts_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- NULL: for life (or until cancelled).
    ends_at         TIMESTAMPTZ,
    -- Set when ended early (cancelled, revoked).
    ended_at        TIMESTAMPTZ,
    ended_by        UUID REFERENCES users (id) ON DELETE SET NULL,
    -- Custom licensing: limits that replace the plan's own for this grant.
    limits_override JSONB,
    -- Custom licensing: a price agreed for this customer (pence, the
    -- plan's period), else the plan's.
    price_pence     INTEGER CHECK (price_pence >= 0),
    -- Why (support's own words); never shown to the customer.
    note            TEXT NOT NULL DEFAULT '' CHECK (char_length(note) <= 500),
    created_by      UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((user_id IS NULL) <> (organisation_id IS NULL)),
    CHECK (ends_at IS NULL OR ends_at > starts_at)
);
CREATE INDEX plan_grants_user ON plan_grants (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX plan_grants_org ON plan_grants (organisation_id) WHERE organisation_id IS NOT NULL;

-- A personal plan only for a person, organisation and licence plans only for
-- an organisation; seats only on licences.
CREATE FUNCTION plan_grants_check() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE k TEXT;
BEGIN
    SELECT kind INTO k FROM plans WHERE id = NEW.plan_id;
    IF (k = 'personal') <> (NEW.user_id IS NOT NULL) THEN
        RAISE EXCEPTION 'plan % is for %', NEW.plan_id, CASE WHEN k = 'personal' THEN 'personal accounts' ELSE 'organisations' END;
    END IF;
    IF NEW.seats IS NOT NULL AND k <> 'licence' THEN
        RAISE EXCEPTION 'only licences have seats';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER plan_grants_check BEFORE INSERT OR UPDATE ON plan_grants
    FOR EACH ROW EXECUTE FUNCTION plan_grants_check();

-- App licences given to particular people, when a licence grant has seats.
-- (With seats NULL everyone has it and nothing is assigned.)
CREATE TABLE plan_assignments (
    user_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    plan_id     TEXT NOT NULL REFERENCES plans (id),
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    assigned_by UUID REFERENCES users (id) ON DELETE SET NULL,
    PRIMARY KEY (user_id)
);

-- Regularly active and last sign-in read the sign-in log by user.
CREATE INDEX IF NOT EXISTS sign_in_log_user_success ON sign_in_log (user_id, created_at DESC) WHERE success;

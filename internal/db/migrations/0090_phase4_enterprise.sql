CREATE TABLE IF NOT EXISTS conditional_access_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    position INT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    action TEXT NOT NULL CHECK (action IN ('allow', 'require_mfa', 'require_passkey', 'block')),
    user_ids UUID[] NOT NULL DEFAULT '{}',
    group_ids UUID[] NOT NULL DEFAULT '{}',
    client_ids TEXT[] NOT NULL DEFAULT '{}',
    ip_ranges CIDR[] NOT NULL DEFAULT '{}',
    exclude_ip_ranges CIDR[] NOT NULL DEFAULT '{}',
    max_session_minutes INT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS conditional_access_policies_org ON conditional_access_policies (organisation_id, position);

CREATE TABLE IF NOT EXISTS group_nested (
    parent_group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    child_group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (parent_group_id, child_group_id),
    CHECK (parent_group_id <> child_group_id)
);

CREATE INDEX IF NOT EXISTS group_nested_child ON group_nested (child_group_id);

CREATE OR REPLACE VIEW effective_licences AS
WITH RECURSIVE effective_members AS (
    SELECT m.user_id, m.group_id, m.added_at
    FROM group_members m
    UNION
    SELECT em.user_id, gn.parent_group_id, greatest(em.added_at, gn.created_at)
    FROM effective_members em
    JOIN group_nested gn ON gn.child_group_id = em.group_id
)
SELECT x.user_id, x.client_id, x.organisation_id, x.direct, x.since, x.joined,
       (x.direct OR o.seats IS NULL OR x.grank <= greatest(o.seats - x.directs, 0)) AS licensed
FROM (
    SELECT a.*,
           count(*) FILTER (WHERE a.direct) OVER (PARTITION BY a.organisation_id, a.client_id) AS directs,
           row_number() OVER (PARTITION BY a.organisation_id, a.client_id, a.direct
                              ORDER BY a.since, a.joined, a.user_id) AS grank
    FROM (
        SELECT s.user_id, s.client_id, u.organisation_id, bool_or(s.direct) AS direct, min(s.since) AS since, min(s.joined) AS joined
        FROM (
            SELECT l.user_id, l.client_id, true AS direct, l.assigned_at AS since, l.assigned_at AS joined FROM user_licences l
            UNION ALL
            SELECT em.user_id, gl.client_id, false, greatest(em.added_at, gl.assigned_at), em.added_at
            FROM effective_members em
            JOIN group_licences gl ON gl.group_id = em.group_id
            JOIN groups g ON g.id = em.group_id
            JOIN users gu ON gu.id = em.user_id
            WHERE g.organisation_id = gu.organisation_id
        ) s
        JOIN users u ON u.id = s.user_id
        WHERE u.status <> 'deleted' AND u.support_for IS NULL
        GROUP BY s.user_id, s.client_id, u.organisation_id
    ) a
) x
LEFT JOIN org_licences o ON o.organisation_id = x.organisation_id AND o.client_id = x.client_id;

CREATE TABLE IF NOT EXISTS group_admin_scopes (
    group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    target_group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, target_group_id)
);

CREATE TABLE IF NOT EXISTS branding_profiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organisation_id UUID NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    logo_url TEXT NOT NULL DEFAULT '',
    accent_color TEXT NOT NULL DEFAULT '',
    background_color TEXT NOT NULL DEFAULT '',
    sign_in_title TEXT NOT NULL DEFAULT '',
    sign_in_subtitle TEXT NOT NULL DEFAULT '',
    support_url TEXT NOT NULL DEFAULT '',
    domains TEXT[] NOT NULL DEFAULT '{}',
    client_ids TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS branding_profiles_org ON branding_profiles (organisation_id);

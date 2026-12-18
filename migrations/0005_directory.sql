-- +goose Up
-- The resources M2 adds (DESIGN.md section 5): groups, service accounts,
-- applications and their credentials, access policies, and role bindings for
-- subjects other than users. Managed through the management API.

-- Resource names: lowercase slugs, unique within their kind, renameable. The
-- immutable id is what everything references.
CREATE DOMAIN resource_name AS text
    CHECK (VALUE ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$');

CREATE TABLE groups (
    id           uuid          PRIMARY KEY,
    name         resource_name NOT NULL UNIQUE,
    description  text          NOT NULL DEFAULT '',
    labels       jsonb         NOT NULL DEFAULT '{}',
    version      bigint        NOT NULL DEFAULT 1,
    create_time  timestamptz   NOT NULL DEFAULT now(),
    update_time  timestamptz   NOT NULL DEFAULT now()
);

-- Machine principals: authenticate with client_credentials (section 7).
CREATE TABLE service_accounts (
    id           uuid          PRIMARY KEY,
    name         resource_name NOT NULL UNIQUE,
    description  text          NOT NULL DEFAULT '',
    labels       jsonb         NOT NULL DEFAULT '{}',
    disabled     boolean       NOT NULL DEFAULT false,
    version      bigint        NOT NULL DEFAULT 1,
    create_time  timestamptz   NOT NULL DEFAULT now(),
    update_time  timestamptz   NOT NULL DEFAULT now()
);

-- Exactly one kind of member per row. Groups nest; the application refuses
-- cycles.
CREATE TABLE group_members (
    group_id            uuid        NOT NULL REFERENCES groups ON DELETE CASCADE,
    user_id             uuid        REFERENCES users ON DELETE CASCADE,
    service_account_id  uuid        REFERENCES service_accounts ON DELETE CASCADE,
    member_group_id     uuid        REFERENCES groups ON DELETE CASCADE,
    create_time         timestamptz NOT NULL DEFAULT now(),
    CHECK (num_nonnulls(user_id, service_account_id, member_group_id) = 1),
    CHECK (member_group_id IS DISTINCT FROM group_id)
);
CREATE UNIQUE INDEX group_members_user ON group_members (group_id, user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX group_members_service_account ON group_members (group_id, service_account_id) WHERE service_account_id IS NOT NULL;
CREATE UNIQUE INDEX group_members_group ON group_members (group_id, member_group_id) WHERE member_group_id IS NOT NULL;
CREATE INDEX group_members_by_user ON group_members (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX group_members_by_service_account ON group_members (service_account_id) WHERE service_account_id IS NOT NULL;
CREATE INDEX group_members_by_group ON group_members (member_group_id) WHERE member_group_id IS NOT NULL;

-- Who may use an application. Rules are evaluated in order; the first whose
-- subjects match decides. No match denies (section 5: deny by default).
CREATE TABLE access_policies (
    id                uuid          PRIMARY KEY,
    name              resource_name NOT NULL UNIQUE,
    description       text          NOT NULL DEFAULT '',
    labels            jsonb         NOT NULL DEFAULT '{}',
    -- Authenticators that count as `hardware` assurance under this policy.
    hardware_aaguids  uuid[]        NOT NULL DEFAULT '{}',
    version           bigint        NOT NULL DEFAULT 1,
    create_time       timestamptz   NOT NULL DEFAULT now(),
    update_time       timestamptz   NOT NULL DEFAULT now()
);

CREATE TABLE access_policy_rules (
    id                uuid    PRIMARY KEY,
    policy_id         uuid    NOT NULL REFERENCES access_policies ON DELETE CASCADE,
    position          integer NOT NULL CHECK (position >= 0),
    effect            text    NOT NULL CHECK (effect IN ('allow', 'deny')),
    everyone          boolean NOT NULL DEFAULT false,
    -- Requirements an allow rule adds; NULL means none.
    assurance         text    CHECK (assurance IN ('mfa', 'passkey', 'hardware')),
    max_age_seconds   integer CHECK (max_age_seconds > 0),
    UNIQUE (policy_id, position)
);

-- RESTRICT: a group or service account a policy names cannot be deleted out
-- from under it. Silently dropping a deny rule's subject would widen access.
CREATE TABLE access_policy_rule_subjects (
    rule_id             uuid NOT NULL REFERENCES access_policy_rules ON DELETE CASCADE,
    group_id            uuid REFERENCES groups ON DELETE RESTRICT,
    service_account_id  uuid REFERENCES service_accounts ON DELETE RESTRICT,
    CHECK (num_nonnulls(group_id, service_account_id) = 1)
);
CREATE INDEX access_policy_rule_subjects_rule ON access_policy_rule_subjects (rule_id);

CREATE TABLE applications (
    id                          uuid          PRIMARY KEY,
    name                        resource_name NOT NULL UNIQUE,
    display_name                text          NOT NULL,
    description                 text          NOT NULL DEFAULT '',
    labels                      jsonb         NOT NULL DEFAULT '{}',
    type                        text          NOT NULL CHECK (type IN ('web', 'spa', 'native', 'device')),
    redirect_uris               text[]        NOT NULL DEFAULT '{}',
    post_logout_redirect_uris   text[]        NOT NULL DEFAULT '{}',
    grant_types                 text[]        NOT NULL,
    scopes                      text[]        NOT NULL,
    token_endpoint_auth_method  text          NOT NULL CHECK (token_endpoint_auth_method IN ('client_secret_basic', 'private_key_jwt', 'none')),
    signing_algorithm           text          NOT NULL CHECK (signing_algorithm IN ('ML-DSA-65', 'RS256', 'ES256', 'EdDSA')),
    access_token_lifetime       integer       NOT NULL CHECK (access_token_lifetime > 0),
    id_token_lifetime           integer       NOT NULL CHECK (id_token_lifetime > 0),
    refresh_token_lifetime      integer       NOT NULL CHECK (refresh_token_lifetime > 0),
    consent                     text          NOT NULL CHECK (consent IN ('implicit', 'explicit')),
    -- NULL: nobody may sign in (deny by default).
    access_policy_id            uuid          REFERENCES access_policies ON DELETE RESTRICT,
    -- Launcher fields (section 11).
    launch_url                  text,
    initiate_login_uri          text,
    category                    text          NOT NULL DEFAULT '',
    show_in_launcher            boolean       NOT NULL DEFAULT false,
    disabled                    boolean       NOT NULL DEFAULT false,
    version                     bigint        NOT NULL DEFAULT 1,
    create_time                 timestamptz   NOT NULL DEFAULT now(),
    update_time                 timestamptz   NOT NULL DEFAULT now()
);
CREATE INDEX applications_policy ON applications (access_policy_id);

-- The groups an application may see in the `groups` claim (section 7: filtered
-- per application).
CREATE TABLE application_groups (
    application_id  uuid NOT NULL REFERENCES applications ON DELETE CASCADE,
    group_id        uuid NOT NULL REFERENCES groups ON DELETE CASCADE,
    PRIMARY KEY (application_id, group_id)
);

-- How an application or service account authenticates to the token endpoint:
-- a secret (stored as its SHA-256; the secret is 256 random bits, so a fast
-- hash is enough) or a public key for private_key_jwt.
CREATE TABLE client_keys (
    id                  uuid        PRIMARY KEY,
    application_id      uuid        REFERENCES applications ON DELETE CASCADE,
    service_account_id  uuid        REFERENCES service_accounts ON DELETE CASCADE,
    kind                text        NOT NULL CHECK (kind IN ('secret', 'public_key')),
    secret_hash         bytea       UNIQUE CHECK (length(secret_hash) = 32),
    public_jwk          jsonb,
    algorithm           text        CHECK (algorithm IN ('ML-DSA-65', 'RS256', 'ES256', 'EdDSA')),
    description         text        NOT NULL DEFAULT '',
    create_time         timestamptz NOT NULL DEFAULT now(),
    expiry              timestamptz,
    last_used           timestamptz,
    CHECK (num_nonnulls(application_id, service_account_id) = 1),
    CHECK (kind <> 'secret' OR (secret_hash IS NOT NULL AND public_jwk IS NULL AND algorithm IS NULL)),
    CHECK (kind <> 'public_key' OR (secret_hash IS NULL AND public_jwk IS NOT NULL AND algorithm IS NOT NULL))
);
CREATE INDEX client_keys_application ON client_keys (application_id) WHERE application_id IS NOT NULL;
CREATE INDEX client_keys_service_account ON client_keys (service_account_id) WHERE service_account_id IS NOT NULL;

-- Role bindings gain service accounts and groups as subjects. `owner` stays a
-- person's role: it is the break-glass role.
ALTER TABLE role_bindings ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE role_bindings
    ADD COLUMN service_account_id uuid REFERENCES service_accounts ON DELETE CASCADE,
    ADD COLUMN group_id uuid REFERENCES groups ON DELETE CASCADE,
    ADD CONSTRAINT role_bindings_one_subject CHECK (num_nonnulls(user_id, service_account_id, group_id) = 1),
    ADD CONSTRAINT role_bindings_owner_is_a_person CHECK (role <> 'owner' OR user_id IS NOT NULL),
    ADD CONSTRAINT role_bindings_service_account_role UNIQUE (service_account_id, role),
    ADD CONSTRAINT role_bindings_group_role UNIQUE (group_id, role);

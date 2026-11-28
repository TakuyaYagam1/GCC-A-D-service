-- +goose Up
CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username varchar(64) COLLATE "C" NOT NULL,
    password_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT users_username_normalized CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,63}$'),
    CONSTRAINT users_username_unique UNIQUE (username),
    CONSTRAINT users_password_hash_bounded CHECK (octet_length(password_hash) BETWEEN 1 AND 255)
);

CREATE TABLE refresh_sessions (
    token_hash bytea PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    replaced_by_hash bytea,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT refresh_sessions_token_hash_length CHECK (octet_length(token_hash) = 32),
    CONSTRAINT refresh_sessions_replacement_hash_length CHECK (replaced_by_hash IS NULL OR octet_length(replaced_by_hash) = 32)
);

CREATE INDEX refresh_sessions_user_id_idx ON refresh_sessions (user_id);
CREATE INDEX refresh_sessions_expiry_idx ON refresh_sessions (expires_at) WHERE revoked_at IS NULL;

CREATE TABLE access_signing_keys (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    private_key bytea NOT NULL,
    public_key bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT access_signing_keys_private_length CHECK (octet_length(private_key) = 64),
    CONSTRAINT access_signing_keys_public_length CHECK (octet_length(public_key) = 32)
);

CREATE TABLE organizations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name varchar(128) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT organizations_name_nonempty CHECK (name <> ''),
    CONSTRAINT organizations_name_trimmed CHECK (name = btrim(name)),
    CONSTRAINT organizations_name_no_controls CHECK (name !~ '[[:cntrl:]]')
);

CREATE TABLE organization_memberships (
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role varchar(16) NOT NULL,
    joined_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, user_id),
    CONSTRAINT organization_memberships_role CHECK (role IN ('owner', 'issuer', 'member'))
);

CREATE UNIQUE INDEX organization_memberships_single_owner_idx
    ON organization_memberships (organization_id) WHERE role = 'owner';
CREATE INDEX organization_memberships_user_org_idx
    ON organization_memberships (user_id, organization_id);

CREATE TABLE organization_invitations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE,
    role varchar(16) NOT NULL,
    created_by_user_id uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    consumed_by_user_id uuid REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT organization_invitations_token_hash_length CHECK (octet_length(token_hash) = 32),
    CONSTRAINT organization_invitations_assignable_role CHECK (role IN ('issuer', 'member')),
    CONSTRAINT organization_invitations_expiry CHECK (expires_at > created_at),
    CONSTRAINT organization_invitations_consumption_pair CHECK ((consumed_at IS NULL) = (consumed_by_user_id IS NULL))
);

CREATE INDEX organization_invitations_pending_expiry_idx
    ON organization_invitations (organization_id, expires_at) WHERE consumed_at IS NULL;

-- +goose Down
DROP INDEX organization_invitations_pending_expiry_idx;
DROP TABLE organization_invitations;
DROP INDEX organization_memberships_user_org_idx;
DROP INDEX organization_memberships_single_owner_idx;
DROP TABLE organization_memberships;
DROP TABLE organizations;
DROP TABLE access_signing_keys;
DROP TABLE refresh_sessions;
DROP TABLE users;

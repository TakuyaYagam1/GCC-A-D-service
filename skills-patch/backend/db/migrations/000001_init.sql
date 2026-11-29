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

CREATE TABLE credential_signing_keys (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    private_key bytea NOT NULL,
    public_key bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT credential_signing_keys_private_length CHECK (octet_length(private_key) = 64),
    CONSTRAINT credential_signing_keys_public_length CHECK (octet_length(public_key) = 32)
);

CREATE TABLE qualification_schemas (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE RESTRICT,
    name varchar(128) NOT NULL,
    claims jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT qualification_schemas_name_nonempty CHECK (name <> ''),
    CONSTRAINT qualification_schemas_claims_shape CHECK (
        CASE WHEN jsonb_typeof(claims) = 'array' THEN jsonb_array_length(claims) = 6 ELSE false END
    ),
    CONSTRAINT qualification_schemas_id_organization_unique UNIQUE (id, organization_id),
    CONSTRAINT qualification_schemas_organization_name_unique UNIQUE (organization_id, name)
);

CREATE TABLE credentials (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    schema_id uuid NOT NULL,
    issuer_organization_id uuid NOT NULL,
    holder_user_id uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    merkle_root bytea NOT NULL,
    issuer_public_key bytea NOT NULL,
    signature bytea NOT NULL,
    issued_at timestamptz NOT NULL,
    CONSTRAINT credentials_schema_owner_fk FOREIGN KEY (schema_id, issuer_organization_id)
        REFERENCES qualification_schemas (id, organization_id) ON DELETE RESTRICT,
    CONSTRAINT credentials_root_length CHECK (octet_length(merkle_root) = 32),
    CONSTRAINT credentials_issuer_key_length CHECK (octet_length(issuer_public_key) = 32),
    CONSTRAINT credentials_signature_length CHECK (octet_length(signature) = 64)
);

CREATE INDEX credentials_holder_user_id_idx ON credentials (holder_user_id, id);

CREATE TABLE credential_claims (
    credential_id uuid NOT NULL REFERENCES credentials (id) ON DELETE CASCADE,
    claim_index smallint NOT NULL,
    name varchar(64) NOT NULL,
    value_type varchar(16) NOT NULL,
    visibility varchar(16) NOT NULL,
    value text NOT NULL,
    PRIMARY KEY (credential_id, claim_index),
    CONSTRAINT credential_claims_index_range CHECK (claim_index BETWEEN 0 AND 5),
    CONSTRAINT credential_claims_name_normalized CHECK (name ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT credential_claims_value_type CHECK (value_type IN ('string', 'integer', 'boolean')),
    CONSTRAINT credential_claims_visibility CHECK (visibility IN ('public', 'private')),
    CONSTRAINT credential_claims_value_bounded CHECK (octet_length(value) <= 4096),
    CONSTRAINT credential_claims_credential_name_unique UNIQUE (credential_id, name)
);

CREATE TABLE evidence_grants (
    token_hash bytea PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    credential_id uuid NOT NULL REFERENCES credentials (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CONSTRAINT evidence_grants_token_hash_length CHECK (octet_length(token_hash) = 32),
    CONSTRAINT evidence_grants_expiry CHECK (expires_at > created_at)
);

CREATE INDEX evidence_grants_pending_expiry_idx
    ON evidence_grants (expires_at) WHERE consumed_at IS NULL;

CREATE TABLE portfolios (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name varchar(128) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT portfolios_name_nonempty CHECK (name <> ''),
    CONSTRAINT portfolios_name_trimmed CHECK (name = btrim(name)),
    CONSTRAINT portfolios_name_no_controls CHECK (name !~ '[[:cntrl:]]')
);

CREATE INDEX portfolios_owner_user_id_idx ON portfolios (owner_user_id);

CREATE TABLE organization_federation_keys (
    organization_id uuid PRIMARY KEY REFERENCES organizations (id) ON DELETE CASCADE,
    key_id varchar(128) NOT NULL,
    public_key bytea NOT NULL,
    private_key bytea,
    is_managed boolean NOT NULL,
    created_at timestamptz NOT NULL,
    CONSTRAINT organization_federation_keys_key_id_valid CHECK (key_id <> '' AND key_id = btrim(key_id) AND key_id !~ '[[:cntrl:]]'),
    CONSTRAINT organization_federation_keys_public_key_length CHECK (octet_length(public_key) = 48),
    CONSTRAINT organization_federation_keys_private_key_length CHECK (private_key IS NULL OR octet_length(private_key) = 32),
    CONSTRAINT organization_federation_keys_private_source CHECK ((is_managed AND private_key IS NOT NULL) OR (NOT is_managed AND private_key IS NULL))
);

CREATE UNIQUE INDEX organization_federation_keys_public_key_idx
    ON organization_federation_keys (public_key);

CREATE TABLE federation_peer_requests (
    id uuid PRIMARY KEY,
    owner_organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    delegate_organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    status varchar(16) NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CONSTRAINT federation_peer_requests_distinct_participants CHECK (owner_organization_id <> delegate_organization_id),
    CONSTRAINT federation_peer_requests_status CHECK (status IN ('pending', 'approved')),
    CONSTRAINT federation_peer_requests_expiry CHECK (expires_at > created_at)
);

CREATE INDEX federation_peer_requests_participants_idx
    ON federation_peer_requests (owner_organization_id, delegate_organization_id, created_at DESC);

CREATE TABLE federation_peer_approvals (
    request_id uuid NOT NULL REFERENCES federation_peer_requests (id) ON DELETE CASCADE,
    participant_organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    signature bytea NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (request_id, participant_organization_id),
    CONSTRAINT federation_peer_approvals_signature_length CHECK (octet_length(signature) = 96)
);

CREATE TABLE federation_edges (
    owner_organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    delegate_organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    request_id uuid NOT NULL UNIQUE,
    kind varchar(16) NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (owner_organization_id, delegate_organization_id),
    CONSTRAINT federation_edges_distinct_participants CHECK (owner_organization_id <> delegate_organization_id),
    CONSTRAINT federation_edges_kind CHECK (kind IN ('peer', 'recovery'))
);

CREATE INDEX federation_edges_delegate_idx
    ON federation_edges (delegate_organization_id, owner_organization_id);

CREATE TABLE vault_records (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    schema_id uuid NOT NULL REFERENCES qualification_schemas (id) ON DELETE RESTRICT,
    audit_phrase text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT vault_records_audit_phrase_bounded CHECK (char_length(audit_phrase) BETWEEN 1 AND 4096)
);

CREATE INDEX vault_records_organization_id_idx ON vault_records (organization_id);
CREATE INDEX vault_records_schema_id_idx ON vault_records (schema_id);

CREATE TABLE vault_capsule_authority_keys (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    private_key bytea NOT NULL,
    public_key bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT vault_capsule_authority_private_length CHECK (octet_length(private_key) = 64),
    CONSTRAINT vault_capsule_authority_public_length CHECK (octet_length(public_key) = 32)
);

-- +goose Down
DROP TABLE vault_capsule_authority_keys;
DROP INDEX vault_records_schema_id_idx;
DROP INDEX vault_records_organization_id_idx;
DROP TABLE vault_records;
DROP INDEX federation_edges_delegate_idx;
DROP TABLE federation_edges;
DROP TABLE federation_peer_approvals;
DROP INDEX federation_peer_requests_participants_idx;
DROP TABLE federation_peer_requests;
DROP INDEX organization_federation_keys_public_key_idx;
DROP TABLE organization_federation_keys;
DROP INDEX portfolios_owner_user_id_idx;
DROP TABLE portfolios;
DROP INDEX evidence_grants_pending_expiry_idx;
DROP TABLE evidence_grants;
DROP TABLE credential_claims;
DROP INDEX credentials_holder_user_id_idx;
DROP TABLE credentials;
DROP TABLE qualification_schemas;
DROP TABLE credential_signing_keys;
DROP INDEX organization_invitations_pending_expiry_idx;
DROP TABLE organization_invitations;
DROP INDEX organization_memberships_user_org_idx;
DROP INDEX organization_memberships_single_owner_idx;
DROP TABLE organization_memberships;
DROP TABLE organizations;
DROP TABLE access_signing_keys;
DROP TABLE refresh_sessions;
DROP TABLE users;

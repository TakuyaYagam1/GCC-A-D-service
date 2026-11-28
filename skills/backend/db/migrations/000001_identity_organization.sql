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

-- +goose Down
DROP TABLE access_signing_keys;
DROP TABLE refresh_sessions;
DROP TABLE users;

-- name: CreateVaultRecord :one
INSERT INTO vault_records (organization_id, schema_id, audit_phrase)
VALUES ($1, $2, $3)
RETURNING id, organization_id, schema_id, created_at;

-- name: GetVaultRecordMetadata :one
SELECT id, organization_id, schema_id, created_at
FROM vault_records
WHERE id = $1;

-- name: GetVaultRecordForRecovery :one
SELECT id, organization_id, schema_id, audit_phrase, created_at
FROM vault_records
WHERE id = $1;

-- name: GetVaultCapsuleAuthorityKey :one
SELECT private_key, public_key
FROM vault_capsule_authority_keys
WHERE singleton = true;

-- name: CreateVaultCapsuleAuthorityKey :exec
INSERT INTO vault_capsule_authority_keys (singleton, private_key, public_key)
VALUES (true, $1, $2)
ON CONFLICT (singleton) DO NOTHING;

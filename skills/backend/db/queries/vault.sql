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

-- name: ListVaultRecords :many
SELECT v.id,
       v.organization_id,
       v.schema_id,
       s.name AS schema_name,
       v.created_at
FROM vault_records AS v
JOIN qualification_schemas AS s ON s.id = v.schema_id
WHERE v.organization_id = $1
ORDER BY v.id ASC
LIMIT $2;

-- name: ListVaultRecordsAfter :many
SELECT v.id,
       v.organization_id,
       v.schema_id,
       s.name AS schema_name,
       v.created_at
FROM vault_records AS v
JOIN qualification_schemas AS s ON s.id = v.schema_id
WHERE v.organization_id = $1 AND v.id > $2
ORDER BY v.id ASC
LIMIT $3;

-- name: GetVaultCapsuleAuthorityKey :one
SELECT private_key, public_key
FROM vault_capsule_authority_keys
WHERE singleton = true;

-- name: CreateVaultCapsuleAuthorityKey :exec
INSERT INTO vault_capsule_authority_keys (singleton, private_key, public_key)
VALUES (true, $1, $2)
ON CONFLICT (singleton) DO NOTHING;

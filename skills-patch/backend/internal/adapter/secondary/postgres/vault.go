package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/TakuyaYagam1/skills/internal/adapter/secondary/postgres/sqlc"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type VaultStore struct {
	queries *sqlc.Queries
}

func NewVaultStore(pool *pgxpool.Pool) *VaultStore {
	return &VaultStore{
		queries: sqlc.New(pool),
	}
}

func (s *VaultStore) Create(ctx context.Context, vault domain.Vault) (domain.VaultRecordMetadata, error) {
	validated, err := domain.NewVault(vault.OrganizationID, vault.SchemaID, vault.AuditPhrase)

	if err != nil || vault.ID != (domain.VaultID{}) || !vault.CreatedAt.IsZero() {
		return domain.VaultRecordMetadata{}, domain.ErrInvalidVaultRecord
	}

	row, err := s.queries.CreateVaultRecord(ctx, sqlc.CreateVaultRecordParams{
		OrganizationID: uuid.UUID(validated.OrganizationID),
		SchemaID:       uuid.UUID(validated.SchemaID),
		AuditPhrase:    validated.AuditPhrase,
	})

	if err != nil {
		return domain.VaultRecordMetadata{}, vaultRepositoryError(err)
	}

	return vaultMetadataFromFields(row.ID, row.OrganizationID, row.SchemaID, row.CreatedAt.Time)
}

func (s *VaultStore) Metadata(ctx context.Context, recordID domain.VaultID) (domain.VaultRecordMetadata, error) {
	if uuid.UUID(recordID) == uuid.Nil {
		return domain.VaultRecordMetadata{}, domain.ErrInvalidVaultRecord
	}

	row, err := s.queries.GetVaultRecordMetadata(ctx, uuid.UUID(recordID))

	if errors.Is(err, pgx.ErrNoRows) {
		return domain.VaultRecordMetadata{}, domain.ErrVaultRecordNotFound
	}

	if err != nil {
		return domain.VaultRecordMetadata{}, fmt.Errorf("query vault record metadata: %w", err)
	}

	return vaultMetadataFromFields(row.ID, row.OrganizationID, row.SchemaID, row.CreatedAt.Time)
}

func (s *VaultStore) ForRecovery(ctx context.Context, recordID domain.VaultID) (domain.Vault, error) {
	if uuid.UUID(recordID) == uuid.Nil {
		return domain.Vault{}, domain.ErrInvalidVaultRecord
	}

	row, err := s.queries.GetVaultRecordForRecovery(ctx, uuid.UUID(recordID))

	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Vault{}, domain.ErrVaultRecordNotFound
	}

	if err != nil {
		return domain.Vault{}, fmt.Errorf("query vault record for recovery: %w", err)
	}

	return vaultFromFields(row.ID, row.OrganizationID, row.SchemaID, row.AuditPhrase, row.CreatedAt.Time)
}

func (s *VaultStore) List(
	ctx context.Context,
	organizationID domain.OrgID,
	after *domain.VaultID,
	limit int,
) ([]domain.VaultRecordSummary, bool, error) {
	if err := validateRepositoryPageLimit(limit); err != nil {
		return nil, false, err
	}

	items := make([]domain.VaultRecordSummary, 0, limit+1)

	if after == nil {
		rows, err := s.queries.ListVaultRecords(ctx, sqlc.ListVaultRecordsParams{
			OrganizationID: uuid.UUID(organizationID),
			Limit:          int32(limit + 1),
		})

		if err != nil {
			return nil, false, fmt.Errorf("list vault records: %w", err)
		}

		for _, row := range rows {
			metadata, err := vaultMetadataFromFields(row.ID, row.OrganizationID, row.SchemaID, row.CreatedAt.Time)

			if err != nil {
				return nil, false, err
			}

			items = append(items, domain.VaultRecordSummary{
				Metadata:   metadata,
				SchemaName: row.SchemaName,
			})
		}
	} else {
		rows, err := s.queries.ListVaultRecordsAfter(ctx, sqlc.ListVaultRecordsAfterParams{
			OrganizationID: uuid.UUID(organizationID),
			ID:             uuid.UUID(*after),
			Limit:          int32(limit + 1),
		})

		if err != nil {
			return nil, false, fmt.Errorf("list vault records after cursor: %w", err)
		}

		for _, row := range rows {
			metadata, err := vaultMetadataFromFields(row.ID, row.OrganizationID, row.SchemaID, row.CreatedAt.Time)

			if err != nil {
				return nil, false, err
			}

			items = append(items, domain.VaultRecordSummary{
				Metadata:   metadata,
				SchemaName: row.SchemaName,
			})
		}
	}

	hasMore := len(items) > limit

	if hasMore {
		items = items[:limit]
	}

	return items, hasMore, nil
}

func (s *VaultStore) Current(ctx context.Context) (domain.CapsuleAuthorityKey, error) {
	stored, err := s.queries.GetVaultCapsuleAuthorityKey(ctx)

	if errors.Is(err, pgx.ErrNoRows) {
		publicKey, privateKey, generateErr := ed25519.GenerateKey(rand.Reader)

		if generateErr != nil {
			return domain.CapsuleAuthorityKey{}, fmt.Errorf("generate capsule authority key: %w", generateErr)
		}

		key, keyErr := domain.NewCapsuleAuthorityKey(privateKey, publicKey)

		if keyErr != nil {
			return domain.CapsuleAuthorityKey{}, keyErr
		}

		if err := s.queries.CreateVaultCapsuleAuthorityKey(ctx, sqlc.CreateVaultCapsuleAuthorityKeyParams{
			PrivateKey: key.PrivateKey[:],
			PublicKey:  key.PublicKey[:],
		}); err != nil {
			return domain.CapsuleAuthorityKey{}, fmt.Errorf("persist capsule authority key: %w", err)
		}

		stored, err = s.queries.GetVaultCapsuleAuthorityKey(ctx)
	}

	if err != nil {
		return domain.CapsuleAuthorityKey{}, fmt.Errorf("load capsule authority key: %w", err)
	}

	return capsuleAuthorityKeyFromFields(stored.PrivateKey, stored.PublicKey)
}

func vaultMetadataFromFields(
	id, organizationID, schemaID uuid.UUID,
	createdAt time.Time,
) (domain.VaultRecordMetadata, error) {
	metadata := domain.VaultRecordMetadata{
		ID:             domain.VaultID(id),
		OrganizationID: domain.OrgID(organizationID),
		SchemaID:       domain.QualificationSchemaID(schemaID),
		CreatedAt:      createdAt,
	}

	if uuid.UUID(metadata.ID) == uuid.Nil || uuid.UUID(metadata.OrganizationID) == uuid.Nil ||
		uuid.UUID(metadata.SchemaID) == uuid.Nil || metadata.CreatedAt.IsZero() {
		return domain.VaultRecordMetadata{}, domain.ErrInvalidVaultRecord
	}

	return metadata, nil
}

func vaultFromFields(
	id, organizationID, schemaID uuid.UUID,
	auditPhrase string,
	createdAt time.Time,
) (domain.Vault, error) {
	vault, err := domain.NewVault(domain.OrgID(organizationID), domain.QualificationSchemaID(schemaID), auditPhrase)

	if err != nil || id == uuid.Nil || createdAt.IsZero() {
		return domain.Vault{}, domain.ErrInvalidVaultRecord
	}

	vault.ID = domain.VaultID(id)
	vault.CreatedAt = createdAt
	return vault, nil
}

func capsuleAuthorityKeyFromFields(privateKey, publicKey []byte) (domain.CapsuleAuthorityKey, error) {
	key, err := domain.NewCapsuleAuthorityKey(privateKey, publicKey)

	if err != nil {
		return domain.CapsuleAuthorityKey{}, domain.ErrInvalidCapsuleAuthorityKey
	}

	return key, nil
}

func vaultRepositoryError(err error) error {
	if databaseError, ok := errors.AsType[*pgconn.PgError](err); ok {
		switch databaseError.Code {
		case "23503":
			switch databaseError.ConstraintName {
			case "vault_records_organization_id_fkey":
				return domain.ErrOrganizationNotFound
			case "vault_records_schema_id_fkey":
				return domain.ErrQualificationSchemaNotFound
			}
		case "23514":
			return domain.ErrInvalidVaultRecord
		}
	}

	return fmt.Errorf("vault persistence: %w", err)
}

var _ outbound.VaultRepository = (*VaultStore)(nil)

var _ outbound.CapsuleAuthorityKeyStore = (*VaultStore)(nil)

package usecase

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/google/uuid"
)

var errCapsuleAuthorityNotInitialized = errors.New("usecase: capsule authority is not initialized")

type Vault struct {
	repository    outbound.VaultRepository
	authorityKeys outbound.CapsuleAuthorityKeyStore
	schemas       outbound.CredentialRepository
	organizations outbound.OrganizationRepository
	federation    *Federation
	clock         Clock

	keyMu       sync.RWMutex
	authority   domain.CapsuleAuthorityKey
	initialized bool
}

func NewVault(
	repository outbound.VaultRepository,
	authorityKeys outbound.CapsuleAuthorityKeyStore,
	schemas outbound.CredentialRepository,
	organizations outbound.OrganizationRepository,
	federation *Federation,
	clock Clock,
) *Vault {
	return &Vault{
		repository:    repository,
		authorityKeys: authorityKeys,
		schemas:       schemas,
		organizations: organizations,
		federation:    federation,
		clock:         clock,
	}
}

func (u *Vault) Initialize(ctx context.Context) error {
	if u.authorityKeys == nil {
		return errCapsuleAuthorityNotInitialized
	}

	u.keyMu.Lock()

	defer u.keyMu.Unlock()

	if u.initialized {
		return nil
	}

	key, err := u.authorityKeys.Current(ctx)

	if err != nil {
		return fmt.Errorf("load capsule authority key: %w", err)
	}

	validated, err := domain.NewCapsuleAuthorityKey(key.PrivateKey[:], key.PublicKey[:])

	if err != nil {
		return fmt.Errorf("validate capsule authority key: %w", err)
	}

	u.authority = validated
	u.initialized = true
	return nil
}

func (u *Vault) CreateRecord(
	ctx context.Context,
	actorID domain.UserID,
	organizationID domain.OrgID,
	schemaID domain.QualificationSchemaID,
	auditPhrase string,
) (domain.VaultRecordMetadata, error) {
	if err := u.requireOwner(ctx, organizationID, actorID); err != nil {
		return domain.VaultRecordMetadata{}, err
	}

	vault, err := domain.NewVault(organizationID, schemaID, auditPhrase)

	if err != nil {
		return domain.VaultRecordMetadata{}, err
	}

	schema, err := u.schemas.Schema(ctx, schemaID)

	if err != nil {
		return domain.VaultRecordMetadata{}, fmt.Errorf("load vault qualification schema: %w", err)
	}

	if schema.ID != schemaID {
		return domain.VaultRecordMetadata{}, domain.ErrQualificationSchemaNotFound
	}

	created, err := u.repository.Create(ctx, vault)

	if err != nil {
		return domain.VaultRecordMetadata{}, fmt.Errorf("create vault record: %w", err)
	}

	if !validVaultMetadata(created) || created.OrganizationID != organizationID || created.SchemaID != schemaID {
		return domain.VaultRecordMetadata{}, domain.ErrInvalidVaultRecord
	}

	return created, nil
}

func (u *Vault) GetRecord(ctx context.Context, actorID domain.UserID, recordID domain.VaultID) (domain.VaultRecordMetadata, error) {
	if uuid.UUID(actorID) == uuid.Nil {
		return domain.VaultRecordMetadata{}, domain.ErrPermissionDenied
	}

	if uuid.UUID(recordID) == uuid.Nil {
		return domain.VaultRecordMetadata{}, domain.ErrInvalidVaultRecord
	}

	metadata, err := u.repository.Metadata(ctx, recordID)

	if err != nil {
		return domain.VaultRecordMetadata{}, fmt.Errorf("load vault record metadata: %w", err)
	}

	if !validVaultMetadata(metadata) || metadata.ID != recordID {
		return domain.VaultRecordMetadata{}, domain.ErrInvalidVaultRecord
	}

	return metadata, nil
}

func (u *Vault) ListRecords(
	ctx context.Context,
	actorID domain.UserID,
	organizationID domain.OrgID,
	limit int,
	cursor string,
) ([]domain.VaultRecordSummary, string, error) {
	if err := validatePageLimit(limit); err != nil {
		return nil, "", err
	}

	if err := u.requireOwner(ctx, organizationID, actorID); err != nil {
		return nil, "", err
	}

	var after *domain.VaultID

	if cursor != "" {
		id, err := domain.ParseVaultCursor(cursor)

		if err != nil {
			return nil, "", err
		}

		after = &id
	}

	items, hasMore, err := u.repository.List(ctx, organizationID, after, limit)

	if err != nil {
		return nil, "", fmt.Errorf("list vault records: %w", err)
	}

	if !hasMore {
		return items, "", nil
	}

	if len(items) == 0 {
		return nil, "", errors.New("vault repository returned an empty continuation page")
	}

	return items, domain.EncodeVaultCursor(items[len(items)-1].Metadata.ID), nil
}

func (u *Vault) CreateCapsule(
	ctx context.Context,
	actorID domain.UserID,
	recordID domain.VaultID,
	delegateOrganizationID domain.OrgID,
) (domain.RecoveryCapsule, error) {
	if uuid.UUID(recordID) == uuid.Nil {
		return domain.RecoveryCapsule{}, domain.ErrInvalidRecoveryCapsule
	}

	metadata, err := u.repository.Metadata(ctx, recordID)

	if err != nil {
		return domain.RecoveryCapsule{}, fmt.Errorf("load vault record for capsule: %w", err)
	}

	if !validVaultMetadata(metadata) || metadata.ID != recordID {
		return domain.RecoveryCapsule{}, domain.ErrInvalidVaultRecord
	}

	if err := u.requireOwner(ctx, metadata.OrganizationID, actorID); err != nil {
		return domain.RecoveryCapsule{}, err
	}

	if uuid.UUID(delegateOrganizationID) == uuid.Nil || delegateOrganizationID == metadata.OrganizationID {
		return domain.RecoveryCapsule{}, domain.ErrInvalidRecoveryCapsule
	}

	allowed, err := u.federation.AllowsRecovery(ctx, metadata.OrganizationID, delegateOrganizationID)

	if err != nil {
		return domain.RecoveryCapsule{}, fmt.Errorf("check vault recovery relation: %w", err)
	}

	if !allowed {
		return domain.RecoveryCapsule{}, domain.ErrPermissionDenied
	}

	key, err := u.currentAuthorityKey()

	if err != nil {
		return domain.RecoveryCapsule{}, err
	}

	issuedAt := u.clock.Now().UTC().Truncate(time.Second)
	capsule, err := domain.NewRecoveryCapsule(metadata, delegateOrganizationID, issuedAt, issuedAt.Add(domain.VaultRecoveryCapsuleLifetime))

	if err != nil {
		return domain.RecoveryCapsule{}, err
	}

	signed, err := capsule.Sign(key)

	if err != nil {
		return domain.RecoveryCapsule{}, fmt.Errorf("sign recovery capsule: %w", err)
	}

	return signed, nil
}

func (u *Vault) RecoverVaultRecord(
	ctx context.Context,
	actorID domain.UserID,
	recordID domain.VaultID,
	capsule domain.RecoveryCapsule,
) (domain.RecoveredVaultRecord, error) {
	if uuid.UUID(actorID) == uuid.Nil {
		return domain.RecoveredVaultRecord{}, domain.ErrPermissionDenied
	}

	if uuid.UUID(recordID) == uuid.Nil {
		return domain.RecoveredVaultRecord{}, domain.ErrInvalidVaultRecord
	}

	metadata, err := u.repository.Metadata(ctx, recordID)

	if err != nil {
		return domain.RecoveredVaultRecord{}, fmt.Errorf("load vault record metadata for recovery: %w", err)
	}

	if !validVaultMetadata(metadata) || metadata.ID != recordID {
		return domain.RecoveredVaultRecord{}, domain.ErrInvalidVaultRecord
	}

	// V3: Match signed capsule identity to the stored target before authorization checks.
	if capsule.RecordID != recordID || capsule.OrganizationID != metadata.OrganizationID || capsule.SchemaID != metadata.SchemaID ||
		!capsule.ExpiresAt.After(u.clock.Now()) {
		return domain.RecoveredVaultRecord{}, domain.ErrInvalidRecoveryCapsule
	}

	key, err := u.currentAuthorityKey()

	if err != nil {
		return domain.RecoveredVaultRecord{}, err
	}

	if err := capsule.Verify(key); err != nil {
		return domain.RecoveredVaultRecord{}, domain.ErrInvalidRecoveryCapsule
	}

	if err := u.requireMember(ctx, capsule.DelegateOrganizationID, actorID); err != nil {
		return domain.RecoveredVaultRecord{}, err
	}

	allowed, err := u.federation.AllowsRecovery(ctx, metadata.OrganizationID, capsule.DelegateOrganizationID)

	if err != nil {
		return domain.RecoveredVaultRecord{}, fmt.Errorf("check recovery relation: %w", err)
	}

	if !allowed {
		return domain.RecoveredVaultRecord{}, domain.ErrPermissionDenied
	}

	vault, err := u.repository.ForRecovery(ctx, recordID)

	if err != nil {
		return domain.RecoveredVaultRecord{}, fmt.Errorf("load vault record for recovery: %w", err)
	}

	if vault.ID != metadata.ID || vault.OrganizationID != metadata.OrganizationID || vault.SchemaID != metadata.SchemaID ||
		vault.CreatedAt.IsZero() {
		return domain.RecoveredVaultRecord{}, domain.ErrInvalidVaultRecord
	}

	if _, err := domain.NewVault(vault.OrganizationID, vault.SchemaID, vault.AuditPhrase); err != nil {
		return domain.RecoveredVaultRecord{}, domain.ErrInvalidVaultRecord
	}

	return domain.RecoveredVaultRecord{
		RecordID:    vault.ID,
		AuditPhrase: vault.AuditPhrase,
	}, nil
}

func (u *Vault) requireOwner(ctx context.Context, organizationID domain.OrgID, actorID domain.UserID) error {
	if uuid.UUID(actorID) == uuid.Nil {
		return domain.ErrPermissionDenied
	}

	role, err := u.organizations.RoleFor(ctx, organizationID, actorID)

	if errors.Is(err, domain.ErrMembershipNotFound) {
		return domain.ErrPermissionDenied
	}

	if err != nil {
		return fmt.Errorf("check vault owner membership: %w", err)
	}

	if role != domain.OrgRoleOwner {
		return domain.ErrPermissionDenied
	}

	return nil
}

func (u *Vault) requireMember(ctx context.Context, organizationID domain.OrgID, actorID domain.UserID) error {
	if uuid.UUID(organizationID) == uuid.Nil || uuid.UUID(actorID) == uuid.Nil {
		return domain.ErrPermissionDenied
	}

	role, err := u.organizations.RoleFor(ctx, organizationID, actorID)

	if errors.Is(err, domain.ErrMembershipNotFound) {
		return domain.ErrPermissionDenied
	}

	if err != nil {
		return fmt.Errorf("check vault delegate membership: %w", err)
	}

	if role != domain.OrgRoleOwner && role != domain.OrgRoleIssuer && role != domain.OrgRoleMember {
		return domain.ErrPermissionDenied
	}

	return nil
}

func (u *Vault) currentAuthorityKey() (domain.CapsuleAuthorityKey, error) {
	u.keyMu.RLock()

	defer u.keyMu.RUnlock()

	if !u.initialized {
		return domain.CapsuleAuthorityKey{}, errCapsuleAuthorityNotInitialized
	}

	return u.authority, nil
}

func validVaultMetadata(metadata domain.VaultRecordMetadata) bool {
	return uuid.UUID(metadata.ID) != uuid.Nil && uuid.UUID(metadata.OrganizationID) != uuid.Nil &&
		uuid.UUID(metadata.SchemaID) != uuid.Nil && !metadata.CreatedAt.IsZero()
}

package v1

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

func (h *Handler) CreateVaultRecord(ctx context.Context, request *api.CreateVaultRecordRequest, params api.CreateVaultRecordParams) (*api.VaultRecord, error) {
	userID, err := currentUserID(ctx)

	if err != nil {
		return nil, err
	}

	record, err := h.features.Vault.CreateRecord(ctx, userID, domain.OrgID(params.OrganizationID), domain.QualificationSchemaID(request.SchemaID), request.AuditPhrase)

	if err != nil {
		return nil, err
	}

	response := vaultRecordToAPI(record)
	return &response, nil
}

func (h *Handler) GetVaultRecord(ctx context.Context, params api.GetVaultRecordParams) (*api.VaultRecord, error) {
	userID, err := currentUserID(ctx)

	if err != nil {
		return nil, err
	}

	record, err := h.features.Vault.GetRecord(ctx, userID, domain.VaultID(params.RecordID))

	if err != nil {
		return nil, err
	}

	response := vaultRecordToAPI(record)
	return &response, nil
}

func (h *Handler) ListVaultRecords(ctx context.Context, params api.ListVaultRecordsParams) (*api.VaultRecordSummaryList, error) {
	userID, err := currentUserID(ctx)

	if err != nil {
		return nil, err
	}

	records, nextCursor, err := h.features.Vault.ListRecords(
		ctx,
		userID,
		domain.OrgID(params.OrganizationID),
		params.Limit.Or(50),
		params.Cursor.Value,
	)

	if err != nil {
		return nil, err
	}

	items := make([]api.VaultRecordSummary, len(records))

	for index, record := range records {
		items[index] = api.VaultRecordSummary{
			ID:             record.Metadata.ID.UUID(),
			OrganizationID: uuid.UUID(record.Metadata.OrganizationID),
			SchemaID:       uuid.UUID(record.Metadata.SchemaID),
			SchemaName:     record.SchemaName,
			CreatedAt:      record.Metadata.CreatedAt,
		}
	}

	return &api.VaultRecordSummaryList{
		Items:      items,
		NextCursor: optionalCursor(nextCursor),
	}, nil
}

func (h *Handler) CreateRecoveryCapsule(ctx context.Context, request *api.CreateRecoveryCapsuleRequest, params api.CreateRecoveryCapsuleParams) (*api.RecoveryCapsule, error) {
	userID, err := currentUserID(ctx)

	if err != nil {
		return nil, err
	}

	capsule, err := h.features.Vault.CreateCapsule(ctx, userID, domain.VaultID(params.RecordID), domain.OrgID(request.DelegateOrganizationID))

	if err != nil {
		return nil, err
	}

	response, err := recoveryCapsuleToAPI(capsule)

	if err != nil {
		return nil, err
	}

	return &response, nil
}

func (h *Handler) RecoverVaultRecord(ctx context.Context, request *api.RecoverVaultRecordRequest, params api.RecoverVaultRecordParams) (*api.RecoveredVaultRecord, error) {
	userID, err := currentUserID(ctx)

	if err != nil {
		return nil, err
	}

	capsule, err := recoveryCapsuleFromAPI(request.Capsule)

	if err != nil {
		return nil, err
	}

	recovered, err := h.features.Vault.RecoverVaultRecord(ctx, userID, domain.VaultID(params.RecordID), capsule)

	if err != nil {
		return nil, err
	}

	return &api.RecoveredVaultRecord{
		RecordID:    uuid.UUID(recovered.RecordID),
		AuditPhrase: recovered.AuditPhrase,
	}, nil
}

func vaultRecordToAPI(record domain.VaultRecordMetadata) api.VaultRecord {
	return api.VaultRecord{
		ID:             uuid.UUID(record.ID),
		OrganizationID: uuid.UUID(record.OrganizationID),
		SchemaID:       uuid.UUID(record.SchemaID),
		CreatedAt:      record.CreatedAt,
	}
}

func recoveryCapsuleToAPI(capsule domain.RecoveryCapsule) (api.RecoveryCapsule, error) {
	if _, err := capsule.SigningBytes(); err != nil {
		return api.RecoveryCapsule{}, err
	}

	return api.RecoveryCapsule{
		RecordID:               uuid.UUID(capsule.RecordID),
		OrganizationID:         uuid.UUID(capsule.OrganizationID),
		DelegateOrganizationID: uuid.UUID(capsule.DelegateOrganizationID),
		SchemaID:               uuid.UUID(capsule.SchemaID),
		IssuedAt:               capsule.IssuedAt,
		ExpiresAt:              capsule.ExpiresAt,
		Signature:              base64.RawURLEncoding.EncodeToString(capsule.Signature[:]),
	}, nil
}

func recoveryCapsuleFromAPI(value api.RecoveryCapsule) (domain.RecoveryCapsule, error) {
	if len(value.Signature) != base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize) {
		return domain.RecoveryCapsule{}, domain.ErrInvalidRecoveryCapsule
	}

	signature, err := base64.RawURLEncoding.Strict().DecodeString(value.Signature)

	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != value.Signature {
		return domain.RecoveryCapsule{}, domain.ErrInvalidRecoveryCapsule
	}

	capsule := domain.RecoveryCapsule{
		RecordID:               domain.VaultID(value.RecordID),
		OrganizationID:         domain.OrgID(value.OrganizationID),
		DelegateOrganizationID: domain.OrgID(value.DelegateOrganizationID),
		SchemaID:               domain.QualificationSchemaID(value.SchemaID),
		IssuedAt:               value.IssuedAt,
		ExpiresAt:              value.ExpiresAt,
	}
	copy(capsule.Signature[:], signature)

	if _, err := capsule.SigningBytes(); err != nil {
		return domain.RecoveryCapsule{}, domain.ErrInvalidRecoveryCapsule
	}

	return capsule, nil
}

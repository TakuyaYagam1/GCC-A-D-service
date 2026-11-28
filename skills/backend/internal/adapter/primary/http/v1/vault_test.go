package v1

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/middleware"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/usecase"
	"github.com/google/uuid"
)

func TestGetVaultRecordRequiresAuthenticationAndExposesOnlyMetadata(t *testing.T) {
	createdAt := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	store := &vaultHTTPStore{vault: domain.Vault{
		ID:             domain.VaultID(uuid.MustParse("11111111-2222-4333-8444-555555555555")),
		OrganizationID: domain.OrgID(uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")),
		SchemaID:       domain.QualificationSchemaID(uuid.MustParse("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")),
		AuditPhrase:    "exact private audit phrase",
		CreatedAt:      createdAt,
	}}
	handler := NewHandler(nil, nil, FeatureSet{Vault: usecase.NewVault(store, store, nil, nil, nil, nil)}, false)
	params := api.GetVaultRecordParams{RecordID: uuid.UUID(store.vault.ID)}
	if _, err := handler.GetVaultRecord(context.Background(), params); !errors.Is(err, domain.ErrInvalidAccessToken) {
		t.Fatalf("GetVaultRecord(anonymous) error = %v, want ErrInvalidAccessToken", err)
	}
	reader := domain.UserID(uuid.MustParse("cccccccc-dddd-4eee-8fff-000000000000"))
	ctx, err := middleware.NewSecurityHandler(vaultHTTPAuthenticator{principal: domain.Principal{UserID: reader}}).HandleAccessToken(
		context.Background(), api.GetVaultRecordOperation, api.AccessToken{Token: "valid"},
	)
	if err != nil {
		t.Fatalf("HandleAccessToken() error = %v", err)
	}
	response, err := handler.GetVaultRecord(ctx, params)
	if err != nil {
		t.Fatalf("GetVaultRecord(nonmember) error = %v", err)
	}
	if response.ID != uuid.UUID(store.vault.ID) || response.OrganizationID != uuid.UUID(store.vault.OrganizationID) ||
		response.SchemaID != uuid.UUID(store.vault.SchemaID) || !response.CreatedAt.Equal(createdAt) {
		t.Fatalf("GetVaultRecord() = %#v, want supplied metadata", response)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "exact private audit phrase") || strings.Contains(string(encoded), "audit_phrase") {
		t.Fatalf("GetVaultRecord() leaked audit phrase: %s", encoded)
	}
	if store.phraseReads != 0 {
		t.Fatalf("metadata handler loaded phrase %d times, want zero", store.phraseReads)
	}
}

func TestRecoveryCapsuleAPIConversionEnforcesCanonicalSignature(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	key, err := domain.NewCapsuleAuthorityKey(privateKey, privateKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	capsule, err := domain.NewRecoveryCapsule(domain.VaultRecordMetadata{
		ID:             domain.VaultID(uuid.MustParse("11111111-2222-4333-8444-555555555555")),
		OrganizationID: domain.OrgID(uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")),
		SchemaID:       domain.QualificationSchemaID(uuid.MustParse("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")),
		CreatedAt:      issuedAt,
	}, domain.OrgID(uuid.MustParse("cccccccc-dddd-4eee-8fff-000000000000")), issuedAt, issuedAt.Add(domain.VaultRecoveryCapsuleLifetime))
	if err != nil {
		t.Fatal(err)
	}
	capsule, err = capsule.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := recoveryCapsuleToAPI(capsule)
	if err != nil {
		t.Fatalf("recoveryCapsuleToAPI() error = %v", err)
	}
	decoded, err := recoveryCapsuleFromAPI(encoded)
	if err != nil {
		t.Fatalf("recoveryCapsuleFromAPI() error = %v", err)
	}
	if decoded != capsule {
		t.Fatalf("capsule round trip = %#v, want %#v", decoded, capsule)
	}
	encoded.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize-1))
	if _, err := recoveryCapsuleFromAPI(encoded); !errors.Is(err, domain.ErrInvalidRecoveryCapsule) {
		t.Fatalf("recoveryCapsuleFromAPI(short signature) error = %v, want ErrInvalidRecoveryCapsule", err)
	}
	encoded, err = recoveryCapsuleToAPI(capsule)
	if err != nil {
		t.Fatal(err)
	}
	encoded.Signature += "="
	if _, err := recoveryCapsuleFromAPI(encoded); !errors.Is(err, domain.ErrInvalidRecoveryCapsule) {
		t.Fatalf("recoveryCapsuleFromAPI(noncanonical signature) error = %v, want ErrInvalidRecoveryCapsule", err)
	}
}

type vaultHTTPAuthenticator struct {
	principal domain.Principal
}

func (auth vaultHTTPAuthenticator) Authenticate(context.Context, string) (domain.Principal, error) {
	return auth.principal, nil
}

type vaultHTTPStore struct {
	vault       domain.Vault
	phraseReads int
}

func (store *vaultHTTPStore) Create(context.Context, domain.Vault) (domain.VaultRecordMetadata, error) {
	return store.vault.Metadata(), nil
}

func (store *vaultHTTPStore) Metadata(_ context.Context, id domain.VaultID) (domain.VaultRecordMetadata, error) {
	if store.vault.ID != id {
		return domain.VaultRecordMetadata{}, domain.ErrVaultRecordNotFound
	}
	return store.vault.Metadata(), nil
}

func (store *vaultHTTPStore) ForRecovery(_ context.Context, id domain.VaultID) (domain.Vault, error) {
	store.phraseReads++
	if store.vault.ID != id {
		return domain.Vault{}, domain.ErrVaultRecordNotFound
	}
	return store.vault, nil
}

func (store *vaultHTTPStore) Current(context.Context) (domain.CapsuleAuthorityKey, error) {
	return domain.CapsuleAuthorityKey{}, domain.ErrInvalidCapsuleAuthorityKey
}

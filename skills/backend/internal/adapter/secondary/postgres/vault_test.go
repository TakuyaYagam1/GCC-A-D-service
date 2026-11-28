package postgres

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

func TestVaultFromFieldsKeepsPhraseOutOfMetadata(t *testing.T) {
	id := uuid.MustParse("11111111-2222-4333-8444-555555555555")
	organizationID := uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
	schemaID := uuid.MustParse("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")
	createdAt := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	vault, err := vaultFromFields(id, organizationID, schemaID, "exact private phrase", createdAt)
	if err != nil {
		t.Fatalf("vaultFromFields() error = %v", err)
	}
	if vault.AuditPhrase != "exact private phrase" || vault.ID != domain.VaultID(id) {
		t.Fatalf("vaultFromFields() = %#v, want exact private phrase and ID", vault)
	}
	metadata, err := json.Marshal(vault.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(metadata), "exact private phrase") || strings.Contains(string(metadata), "audit_phrase") {
		t.Fatalf("Vault.Metadata() leaked private phrase: %s", metadata)
	}
	if _, err := vaultFromFields(id, organizationID, schemaID, "", createdAt); !errors.Is(err, domain.ErrInvalidVaultRecord) {
		t.Fatalf("vaultFromFields(empty phrase) error = %v, want ErrInvalidVaultRecord", err)
	}
}

func TestVaultMetadataFromFieldsRejectsInvalidPersistedValues(t *testing.T) {
	valid := uuid.MustParse("11111111-2222-4333-8444-555555555555")
	createdAt := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	if _, err := vaultMetadataFromFields(valid, valid, valid, createdAt); err != nil {
		t.Fatalf("vaultMetadataFromFields(valid) error = %v", err)
	}
	for _, fields := range []struct {
		id, organizationID, schemaID uuid.UUID
		createdAt                    time.Time
	}{
		{id: uuid.Nil, organizationID: valid, schemaID: valid, createdAt: createdAt},
		{id: valid, organizationID: uuid.Nil, schemaID: valid, createdAt: createdAt},
		{id: valid, organizationID: valid, schemaID: uuid.Nil, createdAt: createdAt},
		{id: valid, organizationID: valid, schemaID: valid},
	} {
		if _, err := vaultMetadataFromFields(fields.id, fields.organizationID, fields.schemaID, fields.createdAt); !errors.Is(err, domain.ErrInvalidVaultRecord) {
			t.Fatalf("vaultMetadataFromFields(%#v) error = %v, want ErrInvalidVaultRecord", fields, err)
		}
	}
}

func TestCapsuleAuthorityKeyFromFieldsChecksIntegrityAndCopiesBytes(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	publicKey := privateKey.Public().(ed25519.PublicKey)
	key, err := capsuleAuthorityKeyFromFields(privateKey, publicKey)
	if err != nil {
		t.Fatalf("capsuleAuthorityKeyFromFields() error = %v", err)
	}
	privateKey[0] ^= 0xff
	publicKey[0] ^= 0xff
	if key.PrivateKey[0] == privateKey[0] || key.PublicKey[0] == publicKey[0] {
		t.Fatal("capsuleAuthorityKeyFromFields() retained caller-owned key slices")
	}
	validPrivate := ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	wrongPublic := append(ed25519.PublicKey(nil), validPrivate.Public().(ed25519.PublicKey)...)
	wrongPublic[0] ^= 0xff
	if _, err := capsuleAuthorityKeyFromFields(validPrivate, wrongPublic); !errors.Is(err, domain.ErrInvalidCapsuleAuthorityKey) {
		t.Fatalf("capsuleAuthorityKeyFromFields(mismatched keys) error = %v, want ErrInvalidCapsuleAuthorityKey", err)
	}
	if _, err := capsuleAuthorityKeyFromFields(validPrivate[:ed25519.PrivateKeySize-1], validPrivate.Public().(ed25519.PublicKey)); !errors.Is(err, domain.ErrInvalidCapsuleAuthorityKey) {
		t.Fatalf("capsuleAuthorityKeyFromFields(short private key) error = %v, want ErrInvalidCapsuleAuthorityKey", err)
	}
}

package domain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

var (
	ErrInvalidVaultRecord         = errors.New("domain: invalid vault record")
	ErrVaultRecordNotFound        = errors.New("domain: vault record not found")
	ErrInvalidRecoveryCapsule     = errors.New("domain: invalid recovery capsule")
	ErrInvalidCapsuleAuthorityKey = errors.New("domain: invalid capsule authority key")
)

const (
	VaultAuditPhraseMaxCharacters = 4096
	VaultRecoveryCapsuleLifetime  = 24 * time.Hour
	capsuleSigningDomain          = "skills:vault-capsule:v1\x00"
	recoveryCapsulePurpose        = "recovery"
)

const vaultCursorPrefix = "vlt1."

type VaultID uuid.UUID

type Vault struct {
	ID             VaultID
	OrganizationID OrgID
	SchemaID       QualificationSchemaID
	AuditPhrase    string
	CreatedAt      time.Time
}

type VaultRecordMetadata struct {
	ID             VaultID
	OrganizationID OrgID
	SchemaID       QualificationSchemaID
	CreatedAt      time.Time
}

type VaultRecordSummary struct {
	Metadata   VaultRecordMetadata
	SchemaName string
}

type RecoveredVaultRecord struct {
	RecordID    VaultID
	AuditPhrase string
}

type CapsuleAuthorityKey struct {
	PrivateKey [ed25519.PrivateKeySize]byte
	PublicKey  [ed25519.PublicKeySize]byte
}

type RecoveryCapsule struct {
	RecordID               VaultID
	OrganizationID         OrgID
	DelegateOrganizationID OrgID
	SchemaID               QualificationSchemaID
	IssuedAt               time.Time
	ExpiresAt              time.Time
	Signature              [ed25519.SignatureSize]byte
}

func (id VaultID) String() string {
	return uuid.UUID(id).String()
}

func (id VaultID) UUID() uuid.UUID {
	return uuid.UUID(id)
}

func EncodeVaultCursor(id VaultID) string {
	value := uuid.UUID(id)
	return vaultCursorPrefix + base64.RawURLEncoding.EncodeToString(value[:])
}

func ParseVaultCursor(value string) (VaultID, error) {
	id, err := parseCursor(value, vaultCursorPrefix)

	if err != nil {
		return VaultID{}, err
	}

	return VaultID(id), nil
}

func ParseVaultID(value string) (VaultID, error) {
	id, err := uuid.Parse(value)

	if err != nil || id == uuid.Nil {
		return VaultID{}, ErrInvalidVaultRecord
	}

	return VaultID(id), nil
}

func NewVault(organizationID OrgID, schemaID QualificationSchemaID, auditPhrase string) (Vault, error) {
	if uuid.UUID(organizationID) == uuid.Nil || uuid.UUID(schemaID) == uuid.Nil || !validVaultAuditPhrase(auditPhrase) {
		return Vault{}, ErrInvalidVaultRecord
	}

	return Vault{
		OrganizationID: organizationID,
		SchemaID:       schemaID,
		AuditPhrase:    auditPhrase,
	}, nil
}

func (vault Vault) Metadata() VaultRecordMetadata {
	return VaultRecordMetadata{
		ID:             vault.ID,
		OrganizationID: vault.OrganizationID,
		SchemaID:       vault.SchemaID,
		CreatedAt:      vault.CreatedAt,
	}
}

func NewCapsuleAuthorityKey(privateKey, publicKey []byte) (CapsuleAuthorityKey, error) {
	var key CapsuleAuthorityKey

	if len(privateKey) != ed25519.PrivateKeySize || len(publicKey) != ed25519.PublicKeySize {
		return key, ErrInvalidCapsuleAuthorityKey
	}

	derivedPrivateKey := ed25519.NewKeyFromSeed(privateKey[:ed25519.SeedSize])

	if !bytes.Equal(derivedPrivateKey, privateKey) || !bytes.Equal(derivedPrivateKey[ed25519.SeedSize:], publicKey) {
		return key, ErrInvalidCapsuleAuthorityKey
	}

	copy(key.PrivateKey[:], privateKey)
	copy(key.PublicKey[:], publicKey)
	return key, nil
}

func NewRecoveryCapsule(
	record VaultRecordMetadata,
	delegateOrganizationID OrgID,
	issuedAt, expiresAt time.Time,
) (RecoveryCapsule, error) {
	capsule := RecoveryCapsule{
		RecordID:               record.ID,
		OrganizationID:         record.OrganizationID,
		DelegateOrganizationID: delegateOrganizationID,
		SchemaID:               record.SchemaID,
		IssuedAt:               issuedAt,
		ExpiresAt:              expiresAt,
	}

	if _, err := capsule.SigningBytes(); err != nil {
		return RecoveryCapsule{}, err
	}

	return capsule, nil
}

func (capsule RecoveryCapsule) SigningBytes() ([]byte, error) {
	if !capsule.valid() {
		return nil, ErrInvalidRecoveryCapsule
	}

	encoded := make([]byte, 0, len(capsuleSigningDomain)+4+len(recoveryCapsulePurpose)+16+16+16+16+8+8)
	encoded = append(encoded, capsuleSigningDomain...)

	var length [4]byte

	binary.BigEndian.PutUint32(length[:], uint32(len(recoveryCapsulePurpose)))
	encoded = append(encoded, length[:]...)
	encoded = append(encoded, recoveryCapsulePurpose...)
	// V3: Sign record and owner identity so a capsule cannot be replayed for another record.
	recordID := uuid.UUID(capsule.RecordID)
	organizationID := uuid.UUID(capsule.OrganizationID)
	schemaID := uuid.UUID(capsule.SchemaID)
	delegateID := uuid.UUID(capsule.DelegateOrganizationID)
	encoded = append(encoded, recordID[:]...)
	encoded = append(encoded, organizationID[:]...)
	encoded = append(encoded, schemaID[:]...)
	encoded = append(encoded, delegateID[:]...)

	var timestamp [8]byte

	binary.BigEndian.PutUint64(timestamp[:], uint64(capsule.IssuedAt.Unix()))
	encoded = append(encoded, timestamp[:]...)
	binary.BigEndian.PutUint64(timestamp[:], uint64(capsule.ExpiresAt.Unix()))
	encoded = append(encoded, timestamp[:]...)
	return encoded, nil
}

func (capsule RecoveryCapsule) Sign(key CapsuleAuthorityKey) (RecoveryCapsule, error) {
	validatedKey, err := NewCapsuleAuthorityKey(key.PrivateKey[:], key.PublicKey[:])

	if err != nil {
		return RecoveryCapsule{}, err
	}

	message, err := capsule.SigningBytes()

	if err != nil {
		return RecoveryCapsule{}, err
	}

	signature := ed25519.Sign(validatedKey.PrivateKey[:], message)
	copy(capsule.Signature[:], signature)
	return capsule, nil
}

func (capsule RecoveryCapsule) Verify(key CapsuleAuthorityKey) error {
	validatedKey, err := NewCapsuleAuthorityKey(key.PrivateKey[:], key.PublicKey[:])

	if err != nil {
		return err
	}

	message, err := capsule.SigningBytes()

	if err != nil {
		return err
	}

	if !ed25519.Verify(validatedKey.PublicKey[:], message, capsule.Signature[:]) {
		return ErrInvalidRecoveryCapsule
	}

	return nil
}

func (capsule RecoveryCapsule) valid() bool {
	if uuid.UUID(capsule.RecordID) == uuid.Nil || uuid.UUID(capsule.OrganizationID) == uuid.Nil ||
		uuid.UUID(capsule.DelegateOrganizationID) == uuid.Nil || uuid.UUID(capsule.SchemaID) == uuid.Nil ||
		capsule.OrganizationID == capsule.DelegateOrganizationID || !canonicalVaultTimestamp(capsule.IssuedAt) ||
		!canonicalVaultTimestamp(capsule.ExpiresAt) || !capsule.ExpiresAt.After(capsule.IssuedAt) ||
		!capsule.ExpiresAt.Equal(capsule.IssuedAt.Add(VaultRecoveryCapsuleLifetime)) {
		return false
	}

	return true
}

func canonicalVaultTimestamp(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond() == 0 && value.Unix() > 0
}

func validVaultAuditPhrase(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}

	characters := utf8.RuneCountInString(value)
	return characters >= 1 && characters <= VaultAuditPhraseMaxCharacters
}

package domain

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestNewVaultValidatesIdentifiersAndPhrase(t *testing.T) {
	ownerID := OrgID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	schemaID := QualificationSchemaID(uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"))
	vault, err := NewVault(ownerID, schemaID, "  Exact\nphrase  ")
	if err != nil {
		t.Fatalf("NewVault() error = %v", err)
	}
	if vault.OrganizationID != ownerID || vault.SchemaID != schemaID || vault.AuditPhrase != "  Exact\nphrase  " {
		t.Fatalf("NewVault() = %#v, want exact identifiers and phrase", vault)
	}
	if _, err := NewVault(OrgID{}, schemaID, "phrase"); !errors.Is(err, ErrInvalidVaultRecord) {
		t.Fatalf("NewVault(zero owner) error = %v, want ErrInvalidVaultRecord", err)
	}
	if _, err := NewVault(ownerID, QualificationSchemaID{}, "phrase"); !errors.Is(err, ErrInvalidVaultRecord) {
		t.Fatalf("NewVault(zero schema) error = %v, want ErrInvalidVaultRecord", err)
	}
	for _, phrase := range []string{"", strings.Repeat("x", VaultAuditPhraseMaxCharacters+1), string([]byte{0xff})} {
		if _, err := NewVault(ownerID, schemaID, phrase); !errors.Is(err, ErrInvalidVaultRecord) {
			t.Fatalf("NewVault(%d-byte phrase) error = %v, want ErrInvalidVaultRecord", len(phrase), err)
		}
	}
	if _, err := NewVault(ownerID, schemaID, strings.Repeat("я", VaultAuditPhraseMaxCharacters)); err != nil {
		t.Fatalf("NewVault(maximum rune count) error = %v", err)
	}
}

func TestCapsuleAuthorityKeyValidatesAndCopiesKeyMaterial(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	key, err := NewCapsuleAuthorityKey(privateKey, publicKey)
	if err != nil {
		t.Fatalf("NewCapsuleAuthorityKey() error = %v", err)
	}
	privateKey[0] ^= 0xff
	publicKey[0] ^= 0xff
	if key.PrivateKey[0] == privateKey[0] || key.PublicKey[0] == publicKey[0] {
		t.Fatal("NewCapsuleAuthorityKey() retained caller-owned key slices")
	}
	if _, err := NewCapsuleAuthorityKey(make([]byte, ed25519.PrivateKeySize-1), make([]byte, ed25519.PublicKeySize)); !errors.Is(err, ErrInvalidCapsuleAuthorityKey) {
		t.Fatalf("NewCapsuleAuthorityKey(short private key) error = %v, want ErrInvalidCapsuleAuthorityKey", err)
	}
	validPrivate := ed25519.NewKeyFromSeed(seed)
	wrongPublic := append(ed25519.PublicKey(nil), validPrivate.Public().(ed25519.PublicKey)...)
	wrongPublic[0] ^= 0xff
	if _, err := NewCapsuleAuthorityKey(validPrivate, wrongPublic); !errors.Is(err, ErrInvalidCapsuleAuthorityKey) {
		t.Fatalf("NewCapsuleAuthorityKey(mismatched pair) error = %v, want ErrInvalidCapsuleAuthorityKey", err)
	}
	inconsistentPrivate := ed25519.NewKeyFromSeed(seed)
	inconsistentPrivate[ed25519.SeedSize] ^= 0xff
	inconsistentPublic := append(ed25519.PublicKey(nil), inconsistentPrivate[ed25519.SeedSize:]...)
	if _, err := NewCapsuleAuthorityKey(inconsistentPrivate, inconsistentPublic); !errors.Is(err, ErrInvalidCapsuleAuthorityKey) {
		t.Fatalf("NewCapsuleAuthorityKey(inconsistent private key) error = %v, want ErrInvalidCapsuleAuthorityKey", err)
	}
}

func TestRecoveryCapsuleSignsOnlyScopedFields(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	key, err := NewCapsuleAuthorityKey(privateKey, privateKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	capsule := RecoveryCapsule{
		RecordID:               VaultID(uuid.MustParse("99999999-8888-4777-8666-555555555555")),
		OrganizationID:         OrgID(uuid.MustParse("11111111-2222-4333-8444-555555555555")),
		DelegateOrganizationID: OrgID(uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")),
		SchemaID:               QualificationSchemaID(uuid.MustParse("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")),
		IssuedAt:               issuedAt,
		ExpiresAt:              issuedAt.Add(VaultRecoveryCapsuleLifetime),
	}
	signed, err := capsule.Sign(key)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	payload, err := signed.SigningBytes()
	if err != nil {
		t.Fatalf("SigningBytes() error = %v", err)
	}
	want := make([]byte, 0, len(capsuleSigningDomain)+4+len(recoveryCapsulePurpose)+16+16+8+8)
	want = append(want, capsuleSigningDomain...)
	var purposeLength [4]byte
	binary.BigEndian.PutUint32(purposeLength[:], uint32(len(recoveryCapsulePurpose)))
	want = append(want, purposeLength[:]...)
	want = append(want, recoveryCapsulePurpose...)
	schemaID := uuid.UUID(signed.SchemaID)
	delegateID := uuid.UUID(signed.DelegateOrganizationID)
	want = append(want, schemaID[:]...)
	want = append(want, delegateID[:]...)
	var timestamp [8]byte
	binary.BigEndian.PutUint64(timestamp[:], uint64(signed.IssuedAt.Unix()))
	want = append(want, timestamp[:]...)
	binary.BigEndian.PutUint64(timestamp[:], uint64(signed.ExpiresAt.Unix()))
	want = append(want, timestamp[:]...)
	if string(payload) != string(want) {
		t.Fatalf("SigningBytes() = %x, want %x", payload, want)
	}
	if err := signed.Verify(key); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	transplanted := signed
	transplanted.RecordID = VaultID(uuid.MustParse("22222222-3333-4444-8555-666666666666"))
	transplanted.OrganizationID = OrgID(uuid.MustParse("cccccccc-dddd-4eee-8fff-000000000000"))
	if err := transplanted.Verify(key); err != nil {
		t.Fatalf("Verify(transplanted identities) error = %v", err)
	}

	for _, test := range []struct {
		name   string
		change func(*RecoveryCapsule)
	}{
		{name: "schema", change: func(value *RecoveryCapsule) {
			value.SchemaID = QualificationSchemaID(uuid.MustParse("cccccccc-dddd-4eee-8fff-000000000000"))
		}},
		{name: "delegate", change: func(value *RecoveryCapsule) {
			value.DelegateOrganizationID = OrgID(uuid.MustParse("dddddddd-eeee-4fff-8000-111111111111"))
		}},
		{name: "issued timestamp", change: func(value *RecoveryCapsule) { value.IssuedAt = value.IssuedAt.Add(time.Second) }},
		{name: "expiry timestamp", change: func(value *RecoveryCapsule) { value.ExpiresAt = value.ExpiresAt.Add(-time.Second) }},
		{name: "signature", change: func(value *RecoveryCapsule) { value.Signature[0] ^= 0xff }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := signed
			test.change(&changed)
			if err := changed.Verify(key); !errors.Is(err, ErrInvalidRecoveryCapsule) {
				t.Fatalf("Verify(tampered %s) error = %v, want ErrInvalidRecoveryCapsule", test.name, err)
			}
		})
	}
}

func TestRecoveryCapsuleRejectsNoncanonicalTimestamp(t *testing.T) {
	issuedAt := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	capsule := RecoveryCapsule{
		RecordID:               VaultID(uuid.New()),
		OrganizationID:         OrgID(uuid.New()),
		DelegateOrganizationID: OrgID(uuid.New()),
		SchemaID:               QualificationSchemaID(uuid.New()),
		IssuedAt:               issuedAt,
		ExpiresAt:              issuedAt.Add(VaultRecoveryCapsuleLifetime),
	}
	for _, timestamp := range []time.Time{
		issuedAt.In(time.FixedZone("offset", 3600)),
		issuedAt.Add(time.Nanosecond),
	} {
		invalid := capsule
		invalid.IssuedAt = timestamp
		if _, err := invalid.SigningBytes(); !errors.Is(err, ErrInvalidRecoveryCapsule) {
			t.Fatalf("SigningBytes(noncanonical timestamp %s) error = %v, want ErrInvalidRecoveryCapsule", timestamp, err)
		}
	}
}

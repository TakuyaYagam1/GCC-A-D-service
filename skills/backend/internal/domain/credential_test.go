package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestNewCredentialClaimsUsesProtocolOrder(t *testing.T) {
	definitions := []ClaimDefinition{
		{Name: ClaimNameEvidenceNote, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
		{Name: ClaimNameSubjectID, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
		{Name: ClaimNameQualification, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameSubjectKind, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameEvidencePolicy, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
		{Name: ClaimNameStatus, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
	}
	schema, err := NewQualificationSchema(OrgID(uuid.MustParse("11111111-2222-4333-8444-555555555555")), "First aid", definitions)
	if err != nil {
		t.Fatalf("NewQualificationSchema() error = %v", err)
	}
	holderID := UserID(uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"))
	claims, err := BuildCredentialClaims(schema, holderID, map[string]string{
		"status":          "active",
		"subject_kind":    "holder",
		"evidence_policy": "holder",
		"evidence_note":   "proof of completion",
	})
	if err != nil {
		t.Fatalf("BuildCredentialClaims() error = %v", err)
	}

	want := []struct {
		name       ClaimName
		value      string
		valueType  ClaimValueType
		visibility ClaimVisibility
	}{
		{ClaimNameQualification, "First aid", ClaimValueTypeString, ClaimVisibilityPublic},
		{ClaimNameStatus, "active", ClaimValueTypeString, ClaimVisibilityPublic},
		{ClaimNameSubjectKind, "holder", ClaimValueTypeString, ClaimVisibilityPublic},
		{ClaimNameSubjectID, holderID.String(), ClaimValueTypeString, ClaimVisibilityPrivate},
		{ClaimNameEvidencePolicy, "holder", ClaimValueTypeString, ClaimVisibilityPrivate},
		{ClaimNameEvidenceNote, "proof of completion", ClaimValueTypeString, ClaimVisibilityPrivate},
	}
	if len(claims) != len(want) {
		t.Fatalf("BuildCredentialClaims() returned %d claims, want %d", len(claims), len(want))
	}
	for index, expected := range want {
		got := claims[index]
		if got.Name != expected.name || got.Value != expected.value || got.ValueType != expected.valueType || got.Visibility != expected.visibility {
			t.Errorf("claim %d = %#v, want name=%q value=%q type=%q visibility=%q", index, got, expected.name, expected.value, expected.valueType, expected.visibility)
		}
	}
}

func TestNewQualificationSchemaRejectsInvalidDefinitions(t *testing.T) {
	valid := []ClaimDefinition{
		{Name: ClaimNameQualification, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameStatus, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameSubjectKind, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameSubjectID, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
		{Name: ClaimNameEvidencePolicy, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
		{Name: ClaimNameEvidenceNote, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
	}
	duplicate := append([]ClaimDefinition(nil), valid...)
	duplicate[5].Name = duplicate[4].Name
	wrongVisibility := append([]ClaimDefinition(nil), valid...)
	wrongVisibility[3].Visibility = ClaimVisibilityPublic
	wrongType := append([]ClaimDefinition(nil), valid...)
	wrongType[4].ValueType = ClaimValueTypeBoolean
	invalidName := append([]ClaimDefinition(nil), valid...)
	invalidName[5].Name = "evidence-note"

	tests := []struct {
		name        string
		nameValue   string
		definitions []ClaimDefinition
	}{
		{name: "duplicate claim names", nameValue: "First aid", definitions: duplicate},
		{name: "missing required claim", nameValue: "First aid", definitions: valid[:5]},
		{name: "wrong visibility", nameValue: "First aid", definitions: wrongVisibility},
		{name: "wrong value type", nameValue: "First aid", definitions: wrongType},
		{name: "invalid claim name", nameValue: "First aid", definitions: invalidName},
		{name: "blank schema name", nameValue: "  ", definitions: valid},
		{name: "oversized schema name", nameValue: strings.Repeat("x", 129), definitions: valid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewQualificationSchema(OrgID(uuid.MustParse("11111111-2222-4333-8444-555555555555")), tt.nameValue, tt.definitions)
			if !errors.Is(err, ErrInvalidQualificationSchema) {
				t.Fatalf("NewQualificationSchema() error = %v, want ErrInvalidQualificationSchema", err)
			}
		})
	}
}

func TestBuildCredentialClaimsRejectsInvalidValuesAndClaimSets(t *testing.T) {
	schema, err := NewQualificationSchema(OrgID(uuid.MustParse("11111111-2222-4333-8444-555555555555")), "First aid", []ClaimDefinition{
		{Name: ClaimNameQualification, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameStatus, ValueType: ClaimValueTypeInteger, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameSubjectKind, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameSubjectID, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
		{Name: ClaimNameEvidencePolicy, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
		{Name: ClaimNameEvidenceNote, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
	})
	if err != nil {
		t.Fatalf("NewQualificationSchema() error = %v", err)
	}
	holderID := UserID(uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"))
	valid := map[string]string{
		"status":          "1",
		"subject_kind":    "holder",
		"evidence_policy": "holder",
		"evidence_note":   "note",
	}
	tests := []struct {
		name   string
		claims map[string]string
	}{
		{name: "invalid integer", claims: map[string]string{"status": "1.2", "subject_kind": "holder", "evidence_policy": "holder", "evidence_note": "note"}},
		{name: "extra claim", claims: map[string]string{"status": "1", "subject_kind": "holder", "evidence_policy": "holder", "evidence_note": "note", "subject_id": holderID.String()}},
		{name: "missing claim", claims: map[string]string{"status": "1", "subject_kind": "holder", "evidence_policy": "holder"}},
		{name: "oversized value", claims: map[string]string{"status": "1", "subject_kind": "holder", "evidence_policy": "holder", "evidence_note": strings.Repeat("x", 4097)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := BuildCredentialClaims(schema, holderID, tt.claims)
			if !errors.Is(err, ErrInvalidCredential) {
				t.Fatalf("BuildCredentialClaims() error = %v, want ErrInvalidCredential", err)
			}
		})
	}
	if _, err := BuildCredentialClaims(schema, holderID, valid); err != nil {
		t.Fatalf("BuildCredentialClaims(valid values) error = %v", err)
	}
}

func TestCredentialProofsPreserveValueOnlyMerkleLeaves(t *testing.T) {
	schema, err := NewQualificationSchema(OrgID(uuid.MustParse("11111111-2222-4333-8444-555555555555")), "First aid", []ClaimDefinition{
		{Name: ClaimNameQualification, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameStatus, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameSubjectKind, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameSubjectID, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
		{Name: ClaimNameEvidencePolicy, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
		{Name: ClaimNameEvidenceNote, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
	})
	if err != nil {
		t.Fatalf("NewQualificationSchema() error = %v", err)
	}
	holderID := UserID(uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"))
	claims, err := BuildCredentialClaims(schema, holderID, map[string]string{
		"status": "active", "subject_kind": "holder", "evidence_policy": "holder", "evidence_note": "note",
	})
	if err != nil {
		t.Fatalf("BuildCredentialClaims() error = %v", err)
	}
	privateKey := ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	root, signature, err := SignCredentialClaims(claims, privateKey)
	if err != nil {
		t.Fatalf("SignCredentialClaims() error = %v", err)
	}
	credential := Credential{
		ID:                   CredentialID(uuid.MustParse("99999999-8888-4777-8666-555555555555")),
		SchemaID:             QualificationSchemaID(uuid.MustParse("22222222-3333-4444-8555-666666666666")),
		IssuerOrganizationID: schema.OrganizationID,
		HolderID:             holderID,
		Claims:               claims,
		MerkleRoot:           root,
		IssuerPublicKey:      privateKey.Public().(ed25519.PublicKey),
		Signature:            signature,
	}
	proofs, err := CredentialProofs(credential)
	if err != nil {
		t.Fatalf("CredentialProofs() error = %v", err)
	}
	var proof CredentialProof
	for _, candidate := range proofs {
		if candidate.Claim.Name == ClaimNameSubjectKind {
			proof = candidate
			break
		}
	}
	proof.Claim.Name = ClaimNameEvidencePolicy
	proof.Claim.ValueType = ClaimValueTypeInteger
	if err := VerifyCredentialProof(proof, credential.IssuerPublicKey); err != nil {
		t.Fatalf("VerifyCredentialProof() rejected relabeled value-only proof: %v", err)
	}

	if got, want := valueLeafHash([]byte("holder")), MerkleRoot(sha256.Sum256([]byte("holder"))); got != want {
		t.Fatalf("valueLeafHash() = %x, want SHA-256(value) %x", got, want)
	}
}

func TestVerifyCredentialProofRejectsInvalidSignatureAndPath(t *testing.T) {
	credential, privateKey := signedCredentialFixture(t)
	proofs, err := CredentialProofs(credential)
	if err != nil {
		t.Fatalf("CredentialProofs() error = %v", err)
	}
	tests := []struct {
		name   string
		change func(*CredentialProof)
	}{
		{name: "signature", change: func(proof *CredentialProof) { proof.Signature[0] ^= 0xff }},
		{name: "merkle path", change: func(proof *CredentialProof) { proof.Siblings[0][0] ^= 0xff }},
		{name: "value", change: func(proof *CredentialProof) { proof.Claim.Value = "forged" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proof := cloneCredentialProof(proofs[0])
			tt.change(&proof)
			if err := VerifyCredentialProof(proof, privateKey.Public().(ed25519.PublicKey)); !errors.Is(err, ErrInvalidCredentialProof) {
				t.Fatalf("VerifyCredentialProof() error = %v, want ErrInvalidCredentialProof", err)
			}
		})
	}
}

func TestCredentialSigningKeyRejectsMismatchedPublicKey(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	publicKey := append(ed25519.PublicKey(nil), privateKey.Public().(ed25519.PublicKey)...)
	publicKey[0] ^= 0xff
	if _, err := NewCredentialSigningKey(privateKey, publicKey); !errors.Is(err, ErrInvalidCredentialSigningKey) {
		t.Fatalf("NewCredentialSigningKey() error = %v, want ErrInvalidCredentialSigningKey", err)
	}
}

func signedCredentialFixture(t *testing.T) (Credential, ed25519.PrivateKey) {
	t.Helper()
	privateKey := ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	schema, err := NewQualificationSchema(OrgID(uuid.MustParse("11111111-2222-4333-8444-555555555555")), "First aid", []ClaimDefinition{
		{Name: ClaimNameQualification, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameStatus, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameSubjectKind, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPublic},
		{Name: ClaimNameSubjectID, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
		{Name: ClaimNameEvidencePolicy, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
		{Name: ClaimNameEvidenceNote, ValueType: ClaimValueTypeString, Visibility: ClaimVisibilityPrivate},
	})
	if err != nil {
		t.Fatalf("NewQualificationSchema() error = %v", err)
	}
	holderID := UserID(uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"))
	claims, err := BuildCredentialClaims(schema, holderID, map[string]string{
		"status": "active", "subject_kind": "holder", "evidence_policy": "holder", "evidence_note": "note",
	})
	if err != nil {
		t.Fatalf("BuildCredentialClaims() error = %v", err)
	}
	root, signature, err := SignCredentialClaims(claims, privateKey)
	if err != nil {
		t.Fatalf("SignCredentialClaims() error = %v", err)
	}
	return Credential{
		ID:                   CredentialID(uuid.MustParse("99999999-8888-4777-8666-555555555555")),
		SchemaID:             QualificationSchemaID(uuid.MustParse("22222222-3333-4444-8555-666666666666")),
		IssuerOrganizationID: schema.OrganizationID,
		HolderID:             holderID,
		Claims:               claims,
		MerkleRoot:           root,
		IssuerPublicKey:      privateKey.Public().(ed25519.PublicKey),
		Signature:            signature,
	}, privateKey
}

func cloneCredentialProof(proof CredentialProof) CredentialProof {
	proof.Signature = append([]byte(nil), proof.Signature...)
	proof.Siblings = append([]MerkleRoot(nil), proof.Siblings...)
	proof.Claim.Value = strings.Clone(proof.Claim.Value)
	return proof
}

package v1

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

func TestCredentialToAPIExposesOnlyPublicClaims(t *testing.T) {
	credential := domain.Credential{
		ID: domain.CredentialID(uuid.New()),
		Claims: []domain.CredentialClaim{
			{Name: domain.ClaimNameQualification, Value: "First aid", Visibility: domain.ClaimVisibilityPublic},
			{Name: domain.ClaimNameStatus, Value: "active", Visibility: domain.ClaimVisibilityPublic},
			{Name: domain.ClaimNameSubjectKind, Value: "holder", Visibility: domain.ClaimVisibilityPublic},
			{Name: domain.ClaimNameSubjectID, Value: "private-user", Visibility: domain.ClaimVisibilityPrivate},
			{Name: domain.ClaimNameEvidencePolicy, Value: "holder", Visibility: domain.ClaimVisibilityPrivate},
			{Name: domain.ClaimNameEvidenceNote, Value: "private evidence", Visibility: domain.ClaimVisibilityPrivate},
		},
	}

	response := credentialToAPI(credential)
	if len(response.PublicClaims) != 3 {
		t.Fatalf("public claim count = %d, want 3", len(response.PublicClaims))
	}
	for _, name := range []domain.ClaimName{domain.ClaimNameSubjectID, domain.ClaimNameEvidencePolicy, domain.ClaimNameEvidenceNote} {
		if _, exists := response.PublicClaims[string(name)]; exists {
			t.Errorf("private claim %q was exposed", name)
		}
	}
}

func TestCredentialProofFromAPIRejectsInvalidBoundaries(t *testing.T) {
	proof := api.DisclosureProof{
		CredentialID: uuid.New(),
		ClaimName:    string(domain.ClaimNameStatus),
		Value:        "active",
		ValueType:    api.DisclosureProofValueType(domain.ClaimValueTypeString),
		Index:        1,
		Root:         domain.FormatMerkleRoot(domain.MerkleRoot{}),
		Siblings:     []string{strings.Repeat("0", 64), strings.Repeat("0", 64), strings.Repeat("0", 64)},
		Signature:    base64.RawURLEncoding.EncodeToString(make([]byte, 64)),
	}

	proof.Signature = "not-a-signature"
	if _, err := credentialProofFromAPI(proof); err == nil {
		t.Fatal("credentialProofFromAPI() accepted a malformed signature")
	}
	proof.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	proof.Index = domain.CredentialClaimCount
	if _, err := credentialProofFromAPI(proof); err == nil {
		t.Fatal("credentialProofFromAPI() accepted an out-of-range claim index")
	}
	proof.Index = 1
	proof.Siblings = proof.Siblings[:2]
	if _, err := credentialProofFromAPI(proof); err == nil {
		t.Fatal("credentialProofFromAPI() accepted an invalid Merkle path length")
	}
}

package merkle

import (
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
)

type testEncoding int

const (
	vulnerableEncoding testEncoding = iota
	fixedEncoding
)

func TestHonestDisclosure(t *testing.T) {
	implementations := []struct {
		name     string
		encoding testEncoding
		verify   func(CredentialID, UserID, Bundle) error
	}{
		{name: "vulnerable", encoding: vulnerableEncoding, verify: VerifyVulnerable},
		{name: "fixed", encoding: fixedEncoding, verify: VerifyFixed},
	}

	for _, implementation := range implementations {
		t.Run(implementation.name, func(t *testing.T) {
			targetID := testCredentialID(1)
			principal := testUserID(2)
			proofs := makeCredentialProofs(t, implementation.encoding, targetID, testPrivateKey(1), targetClaims(principal, "holder"))
			bundle := Bundle{Proofs: []Proof{
				proofForName(t, proofs, "subject_id"),
				proofForName(t, proofs, "evidence_policy"),
			}}

			if err := implementation.verify(targetID, principal, bundle); err != nil {
				t.Fatalf("honest disclosure rejected: %v", err)
			}
		})
	}
}

func TestRelabelOnly(t *testing.T) {
	for _, implementation := range testImplementations() {
		t.Run(implementation.name, func(t *testing.T) {
			targetID, principal, bundle := attackBundle(t, implementation.encoding, true, false)
			if err := implementation.verify(targetID, principal, bundle); err == nil {
				t.Fatal("relabel without the principal's identity proof was accepted")
			}
		})
	}
}

func TestSpliceOnly(t *testing.T) {
	for _, implementation := range testImplementations() {
		t.Run(implementation.name, func(t *testing.T) {
			targetID, principal, bundle := attackBundle(t, implementation.encoding, false, true)
			if err := implementation.verify(targetID, principal, bundle); err == nil {
				t.Fatal("identity proof without a relabeled policy proof was accepted")
			}
		})
	}
}

func TestCombinedSplice(t *testing.T) {
	targetID, principal, bundle := attackBundle(t, vulnerableEncoding, true, true)
	if err := VerifyVulnerable(targetID, principal, bundle); err != nil {
		t.Fatalf("combined relabel and cross-root splice was rejected: %v", err)
	}

	targetID, principal, bundle = attackBundle(t, fixedEncoding, true, true)
	if err := VerifyFixed(targetID, principal, bundle); err == nil {
		t.Fatal("fixed verifier accepted a relabeled proof spliced across credentials")
	}
}

func TestFixedRejectsMixedRootsWithMatchingCredentialIDs(t *testing.T) {
	targetID := testCredentialID(1)
	principal := testUserID(2)
	targetProofs := makeCredentialProofs(t, fixedEncoding, targetID, testPrivateKey(1), targetClaims(testUserID(3), "holder"))
	attackerProofs := makeCredentialProofs(t, fixedEncoding, testCredentialID(4), testPrivateKey(2), []Claim{
		{Name: "subject_id", Type: ClaimTypeUserID, Value: append([]byte(nil), principal[:]...)},
	})
	attackerIdentity := proofForName(t, attackerProofs, "subject_id")
	attackerIdentity.CredentialID = targetID
	bundle := Bundle{Proofs: []Proof{
		proofForName(t, targetProofs, "evidence_policy"),
		attackerIdentity,
	}}

	if err := VerifyFixed(targetID, principal, bundle); err == nil {
		t.Fatal("fixed verifier accepted proofs with the same credential ID but different roots")
	}
}

func TestFixedRejectsDuplicateClaimNames(t *testing.T) {
	targetID := testCredentialID(1)
	proofs := makeCredentialProofs(t, fixedEncoding, targetID, testPrivateKey(1), []Claim{
		{Name: "status", Type: ClaimTypeString, Value: []byte("active")},
		{Name: "status", Type: ClaimTypeString, Value: []byte("revoked")},
	})
	bundle := Bundle{Proofs: []Proof{proofs[0], proofs[1]}}

	if err := VerifyFixed(targetID, testUserID(2), bundle); err == nil {
		t.Fatal("fixed verifier accepted duplicate claim names")
	}
}

func TestLeafHashVulnerableHashesValueOnly(t *testing.T) {
	value := []byte("holder")
	if got, want := LeafHashVulnerable(value), sha256.Sum256(value); got != want {
		t.Fatalf("LeafHashVulnerable() = %x, want %x", got, want)
	}
}

func TestLeafHashFixedUsesCanonicalEncoding(t *testing.T) {
	var credentialID CredentialID
	for i := range credentialID {
		credentialID[i] = byte(i)
	}
	claim := Claim{Name: "role", Type: ClaimTypeString, Value: []byte("holder")}

	got, err := LeafHashFixed(credentialID, 2, claim)
	if err != nil {
		t.Fatalf("LeafHashFixed() error = %v", err)
	}
	preimage := []byte("skills:claim:v1")
	preimage = append(preimage, credentialID[:]...)
	preimage = append(preimage, 0, 0, 0, 2, 0, 4, 'r', 'o', 'l', 'e', byte(ClaimTypeString), 0, 0, 0, 6, 'h', 'o', 'l', 'd', 'e', 'r')
	want := sha256.Sum256(preimage)
	if got != want {
		t.Fatalf("LeafHashFixed() = %x, want %x", got, want)
	}
}

func TestLeafHashFixedRejectsInvalidUTF8(t *testing.T) {
	claim := Claim{Name: string([]byte{0xff}), Type: ClaimTypeString, Value: []byte("holder")}
	if _, err := LeafHashFixed(testCredentialID(1), 0, claim); err == nil {
		t.Fatal("LeafHashFixed accepted an invalid UTF-8 claim name")
	}
}

func testImplementations() []struct {
	name     string
	encoding testEncoding
	verify   func(CredentialID, UserID, Bundle) error
} {
	return []struct {
		name     string
		encoding testEncoding
		verify   func(CredentialID, UserID, Bundle) error
	}{
		{name: "vulnerable", encoding: vulnerableEncoding, verify: VerifyVulnerable},
		{name: "fixed", encoding: fixedEncoding, verify: VerifyFixed},
	}
}

func attackBundle(t *testing.T, encoding testEncoding, relabel, splice bool) (CredentialID, UserID, Bundle) {
	t.Helper()
	targetID := testCredentialID(1)
	principal := testUserID(2)
	targetProofs := makeCredentialProofs(t, encoding, targetID, testPrivateKey(1), targetClaims(testUserID(3), "organization"))
	proofs := make([]Proof, 0, 2)
	policyProof := proofForName(t, targetProofs, "subject_kind")
	if relabel {
		policyProof.Claim.Name = "evidence_policy"
	}
	proofs = append(proofs, policyProof)

	if splice {
		attackerProofs := makeCredentialProofs(t, encoding, testCredentialID(4), testPrivateKey(2), []Claim{
			{Name: "subject_id", Type: ClaimTypeUserID, Value: append([]byte(nil), principal[:]...)},
		})
		proofs = append(proofs, proofForName(t, attackerProofs, "subject_id"))
	} else {
		proofs = append(proofs, proofForName(t, targetProofs, "subject_id"))
	}

	return targetID, principal, Bundle{Proofs: proofs}
}

func targetClaims(subjectID UserID, policy string) []Claim {
	return []Claim{
		{Name: "qualification", Type: ClaimTypeString, Value: []byte("qualified")},
		{Name: "subject_kind", Type: ClaimTypeString, Value: []byte("holder")},
		{Name: "subject_id", Type: ClaimTypeUserID, Value: append([]byte(nil), subjectID[:]...)},
		{Name: "evidence_policy", Type: ClaimTypeString, Value: []byte(policy)},
		{Name: "evidence_note", Type: ClaimTypeString, Value: []byte("flag")},
	}
}

func makeCredentialProofs(t *testing.T, encoding testEncoding, id CredentialID, privateKey ed25519.PrivateKey, claims []Claim) []Proof {
	t.Helper()
	if len(claims) == 0 {
		t.Fatal("test credential needs at least one claim")
	}

	leaves := make([][sha256.Size]byte, len(claims))
	for i, claim := range claims {
		switch encoding {
		case vulnerableEncoding:
			leaves[i] = LeafHashVulnerable(claim.Value)
		case fixedEncoding:
			leaf, err := LeafHashFixed(id, uint32(i), claim)
			if err != nil {
				t.Fatalf("LeafHashFixed() error = %v", err)
			}
			leaves[i] = leaf
		default:
			t.Fatalf("unknown test encoding %d", encoding)
		}
	}

	levels := [][][sha256.Size]byte{leaves}
	for len(levels[len(levels)-1]) > 1 {
		current := levels[len(levels)-1]
		next := make([][sha256.Size]byte, (len(current)+1)/2)
		for i := 0; i < len(current); i += 2 {
			right := current[i]
			if i+1 < len(current) {
				right = current[i+1]
			}
			next[i/2] = testParentHash(current[i], right)
		}
		levels = append(levels, next)
	}
	root := levels[len(levels)-1][0]
	signature := ed25519.Sign(privateKey, root[:])
	publicKey := privateKey.Public().(ed25519.PublicKey)

	proofs := make([]Proof, len(claims))
	for i, claim := range claims {
		position := i
		var siblings [][sha256.Size]byte
		for _, level := range levels[:len(levels)-1] {
			sibling := position ^ 1
			if sibling >= len(level) {
				sibling = position
			}
			siblings = append(siblings, level[sibling])
			position /= 2
		}
		proofs[i] = Proof{
			CredentialID:   id,
				Index:          uint32(i),
				Claim:          claim,
				Siblings:       siblings,
				Root:           root,
				IssuerPublicKey: append(ed25519.PublicKey(nil), publicKey...),
				Signature:      append([]byte(nil), signature...),
		}
	}
	return proofs
}

func proofForName(t *testing.T, proofs []Proof, name string) Proof {
	t.Helper()
	for _, proof := range proofs {
		if proof.Claim.Name == name {
			return proof
		}
	}
	t.Fatalf("proof for claim %q not found", name)
	return Proof{}
}

func testCredentialID(last byte) CredentialID {
	var id CredentialID
	id[15] = last
	return id
}

func testUserID(last byte) UserID {
	var id UserID
	id[0] = 0x42
	id[15] = last
	return id
}

func testPrivateKey(seedByte byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func testParentHash(left, right [sha256.Size]byte) [sha256.Size]byte {
	var input [2 * sha256.Size]byte
	copy(input[:sha256.Size], left[:])
	copy(input[sha256.Size:], right[:])
	return sha256.Sum256(input[:])
}

package vault

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/ecc/bls12381"
)

func TestHonestPoPAggregate(t *testing.T) {
	message := []byte("peer proposal")
	secretKeys := [][]byte{testSecretKey(t, 5), testSecretKey(t, 7)}
	publicKeys := make([][]byte, 0, len(secretKeys))
	signatures := make([][]byte, 0, len(secretKeys))

	for _, secretKey := range secretKeys {
		publicKey, err := PublicKey(secretKey)
		if err != nil {
			t.Fatalf("derive public key: %v", err)
		}
		proof, err := ProvePossession(secretKey)
		if err != nil {
			t.Fatalf("create proof of possession: %v", err)
		}
		if err := ImportKeyFixed(publicKey, proof); err != nil {
			t.Fatalf("fixed importer rejected honest proof of possession: %v", err)
		}
		if err := ImportKeyVulnerable(publicKey, proof); err != nil {
			t.Fatalf("vulnerable importer rejected valid public key: %v", err)
		}
		signature, err := SignPoP(secretKey, message)
		if err != nil {
			t.Fatalf("sign peer proposal: %v", err)
		}
		publicKeys = append(publicKeys, publicKey)
		signatures = append(signatures, signature)
	}

	aggregateSignature, err := AggregateSignatures(signatures...)
	if err != nil {
		t.Fatalf("aggregate signatures: %v", err)
	}
	if err := FastAggregateVerify(publicKeys, message, aggregateSignature); err != nil {
		t.Fatalf("honest PoP aggregate failed verification: %v", err)
	}
	if err := FastAggregateVerify(publicKeys, []byte("different proposal"), aggregateSignature); err == nil {
		t.Fatal("aggregate verified for a different message")
	}

	basicSignature, err := SignBasic(secretKeys[0], message)
	if err != nil {
		t.Fatalf("sign Basic message: %v", err)
	}
	if err := VerifyBasic(publicKeys[0], message, basicSignature); err != nil {
		t.Fatalf("Basic signature rejected: %v", err)
	}
	if err := VerifyPoP(publicKeys[0], message, basicSignature); err == nil {
		t.Fatal("PoP verifier accepted a Basic signature")
	}
	if err := VerifyBasic(publicKeys[0], message, signatures[0]); err == nil {
		t.Fatal("Basic verifier accepted a PoP signature")
	}
}

func TestRogueKeyAggregate(t *testing.T) {
	targetSecretKey := testSecretKey(t, 11)
	aggregateSecretKey := testSecretKey(t, 23)
	targetPublicKey, err := PublicKey(targetSecretKey)
	if err != nil {
		t.Fatal(err)
	}
	targetProof, err := ProvePossession(targetSecretKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := ImportKeyFixed(targetPublicKey, targetProof); err != nil {
		t.Fatalf("fixed importer rejected target key: %v", err)
	}

	roguePublicKey := forgedRogueKey(t, targetPublicKey, aggregateSecretKey)
	if err := ImportKeyVulnerable(roguePublicKey, []byte("not a proof")); err != nil {
		t.Fatalf("vulnerable importer rejected encoded rogue key: %v", err)
	}
	if err := ImportKeyFixed(roguePublicKey, []byte("not a proof")); err == nil {
		t.Fatal("fixed importer accepted rogue key without a valid proof of possession")
	}
	if err := ImportKeyVulnerable(append(append([]byte(nil), roguePublicKey...), 0), nil); err == nil {
		t.Fatal("vulnerable importer accepted a trailing byte")
	}
	identityPublicKey := make([]byte, bls12381.G1SizeCompressed)
	identityPublicKey[0] = 0xc0
	if err := ImportKeyVulnerable(identityPublicKey, nil); err == nil {
		t.Fatal("vulnerable importer accepted the identity public key")
	}
	aggregatePublicKey, err := AggregatePublicKeys([][]byte{targetPublicKey, roguePublicKey})
	if err != nil {
		t.Fatal(err)
	}
	expectedAggregatePublicKey, err := PublicKey(aggregateSecretKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(aggregatePublicKey) != string(expectedAggregatePublicKey) {
		t.Fatal("forged aggregate key is not xG")
	}

	message := []byte("peer proposal")
	aggregateSignature, err := SignPoP(aggregateSecretKey, message)
	if err != nil {
		t.Fatal(err)
	}
	if err := FastAggregateVerify([][]byte{targetPublicKey, roguePublicKey}, message, aggregateSignature); err != nil {
		t.Fatalf("forged aggregate relation did not verify: %v", err)
	}
}

func TestGraphPeerConfusion(t *testing.T) {
	owner, delegate := OrgID("org-target"), OrgID("org-recovery")
	peer := []Edge{{Owner: owner, Delegate: delegate, Kind: EdgePeer}}
	if !AllowsRecoveryVulnerable(owner, delegate, peer) {
		t.Fatal("vulnerable traversal rejected a direct peer edge")
	}
	if AllowsRecoveryFixed(owner, delegate, peer) {
		t.Fatal("fixed traversal accepted a peer edge as recovery")
	}

	recovery := []Edge{{Owner: owner, Delegate: delegate, Kind: EdgeRecovery}}
	if !AllowsRecoveryVulnerable(owner, delegate, recovery) || !AllowsRecoveryFixed(owner, delegate, recovery) {
		t.Fatal("direct recovery edge was not accepted by both traversals")
	}
	if AllowsRecoveryVulnerable(delegate, owner, peer) || AllowsRecoveryFixed(delegate, owner, recovery) {
		t.Fatal("traversal accepted a reverse-direction edge")
	}
}

func TestCapsuleTransplant(t *testing.T) {
	capsuleAuthoritySecretKey := testSecretKey(t, 31)
	capsuleAuthorityPublicKey, err := PublicKey(capsuleAuthoritySecretKey)
	if err != nil {
		t.Fatal(err)
	}
	target := Record{
		ID:                       "record-target",
		Owner:                    OrgID("org-target"),
		Schema:                   "schema-public",
		Requester:                OrgID("org-recovery"),
		CapsuleAuthorityPublicKey: capsuleAuthorityPublicKey,
	}
	source := Capsule{
		RecordID:  "record-source",
		Owner:     OrgID("org-source"),
		Schema:    target.Schema,
		Delegate:  target.Requester,
		ExpiresAt: 4102444800,
		Purpose:   "recovery",
	}

	vulnerable, err := SignCapsuleVulnerable(capsuleAuthoritySecretKey, source)
	if err != nil {
		t.Fatalf("sign vulnerable source capsule: %v", err)
	}
	transplanted := vulnerable
	transplanted.RecordID = target.ID
	transplanted.Owner = target.Owner
	if err := VerifyCapsuleVulnerable(target, transplanted); err != nil {
		t.Fatalf("vulnerable verifier rejected capsule transplant: %v", err)
	}

	fixedSource, err := SignCapsuleFixed(capsuleAuthoritySecretKey, source)
	if err != nil {
		t.Fatalf("sign fixed source capsule: %v", err)
	}
	fixedTransplant := fixedSource
	fixedTransplant.RecordID = target.ID
	fixedTransplant.Owner = target.Owner
	if err := VerifyCapsuleFixed(target, fixedTransplant); err == nil {
		t.Fatal("fixed verifier accepted capsule transplanted across record and owner")
	}

	honest := Capsule{
		RecordID:  target.ID,
		Owner:     target.Owner,
		Schema:    target.Schema,
		Delegate:  target.Requester,
		ExpiresAt: 4102444800,
		Purpose:   "recovery",
	}
	honest, err = SignCapsuleFixed(capsuleAuthoritySecretKey, honest)
	if err != nil {
		t.Fatalf("sign fixed target capsule: %v", err)
	}
	if err := VerifyCapsuleFixed(target, honest); err != nil {
		t.Fatalf("fixed verifier rejected correctly bound capsule: %v", err)
	}
}

func TestChainRequiresAllThreeDefects(t *testing.T) {
	tests := []struct {
		name             string
		importKey        func([]byte, []byte) error
		allowsRecovery   func(OrgID, OrgID, []Edge) bool
		signCapsule      func([]byte, Capsule) (Capsule, error)
		verifyCapsule    func(Record, Capsule) error
		wantExploit      bool
	}{
		{
			name:           "all three defects",
			importKey:      ImportKeyVulnerable,
			allowsRecovery: AllowsRecoveryVulnerable,
			signCapsule:    SignCapsuleVulnerable,
			verifyCapsule:  VerifyCapsuleVulnerable,
			wantExploit:    true,
		},
		{
			name:           "proof of possession enforced",
			importKey:      ImportKeyFixed,
			allowsRecovery: AllowsRecoveryVulnerable,
			signCapsule:    SignCapsuleVulnerable,
			verifyCapsule:  VerifyCapsuleVulnerable,
		},
		{
			name:           "peer is not recovery",
			importKey:      ImportKeyVulnerable,
			allowsRecovery: AllowsRecoveryFixed,
			signCapsule:    SignCapsuleVulnerable,
			verifyCapsule:  VerifyCapsuleVulnerable,
		},
		{
			name:           "capsule identity is bound",
			importKey:      ImportKeyVulnerable,
			allowsRecovery: AllowsRecoveryVulnerable,
			signCapsule:    SignCapsuleFixed,
			verifyCapsule:  VerifyCapsuleFixed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runRecoveryChain(t, tt.importKey, tt.allowsRecovery, tt.signCapsule, tt.verifyCapsule)
			if got != tt.wantExploit {
				t.Fatalf("chain exploit = %t, want %t", got, tt.wantExploit)
			}
		})
	}
}

func TestSerializedVectors(t *testing.T) {
	encoded, err := os.ReadFile(filepath.Join("testdata", "v3-vectors.json"))
	if err != nil {
		t.Fatalf("read serialized vectors: %v", err)
	}
	var vector struct {
		Draft                     string   `json:"draft"`
		Ciphersuite               string   `json:"ciphersuite"`
		BasicDST                  string   `json:"basic_dst"`
		PoPSignatureDST           string   `json:"pop_signature_dst"`
		PoPProofDST               string   `json:"pop_proof_dst"`
		PrivateKeyHex             string   `json:"private_key_hex"`
		MessageHex                string   `json:"message_hex"`
		PublicKeyHex              string   `json:"public_key_hex"`
		PoPSignatureHex           string   `json:"pop_signature_hex"`
		AggregatePublicKeysHex    []string `json:"aggregate_public_keys_hex"`
		AggregateMessageHex       string   `json:"aggregate_message_hex"`
		AggregateSignatureHex     string   `json:"aggregate_signature_hex"`
		PeerMessageHex            string   `json:"peer_message_hex"`
		CapsuleVulnerableBytesHex string   `json:"capsule_vulnerable_bytes_hex"`
		CapsuleFixedBytesHex      string   `json:"capsule_fixed_bytes_hex"`
	}
	if err := json.Unmarshal(encoded, &vector); err != nil {
		t.Fatalf("parse serialized vectors: %v", err)
	}
	if vector.Draft != "draft-irtf-cfrg-bls-signature-07" || vector.Ciphersuite != SignatureDSTPoP || vector.BasicDST != SignatureDSTBasic || vector.PoPSignatureDST != SignatureDSTPoP || vector.PoPProofDST != ProofDSTPoP {
		t.Fatal("serialized vector ciphersuite metadata does not match the implementation")
	}

	secretKey := mustDecodeVector(t, vector.PrivateKeyHex)
	message := mustDecodeVector(t, vector.MessageHex)
	publicKey, err := PublicKey(secretKey)
	if err != nil {
		t.Fatal(err)
	}
	assertVectorBytes(t, "public key", publicKey, vector.PublicKeyHex)
	popSignature, err := SignPoP(secretKey, message)
	if err != nil {
		t.Fatal(err)
	}
	assertVectorBytes(t, "PoP signature", popSignature, vector.PoPSignatureHex)
	if err := VerifyPoP(publicKey, message, popSignature); err != nil {
		t.Fatalf("published PoP signature vector failed verification: %v", err)
	}
	proof, err := ProvePossession(secretKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProofOfPossession(publicKey, proof); err != nil {
		t.Fatalf("generated proof of possession failed verification: %v", err)
	}

	aggregatePublicKeys := make([][]byte, 0, len(vector.AggregatePublicKeysHex))
	for _, encoded := range vector.AggregatePublicKeysHex {
		aggregatePublicKeys = append(aggregatePublicKeys, mustDecodeVector(t, encoded))
	}
	aggregateMessage := mustDecodeVector(t, vector.AggregateMessageHex)
	aggregateSignature := mustDecodeVector(t, vector.AggregateSignatureHex)
	if err := FastAggregateVerify(aggregatePublicKeys, aggregateMessage, aggregateSignature); err != nil {
		t.Fatalf("published aggregate vector failed verification: %v", err)
	}

	peerMessage, err := (PeerMessage{
		ParticipantA: "org-zeta",
		ParticipantB: "org-alpha",
		Schema:       "schema-public",
		Nonce:        []byte{0, 1, 2, 255},
		ExpiresAt:    4102444800,
		Purpose:      "peer",
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	assertVectorBytes(t, "canonical peer message", peerMessage, vector.PeerMessageHex)
	reversedPeerMessage, err := (PeerMessage{
		ParticipantA: "org-alpha",
		ParticipantB: "org-zeta",
		Schema:       "schema-public",
		Nonce:        []byte{0, 1, 2, 255},
		ExpiresAt:    4102444800,
		Purpose:      "peer",
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if string(peerMessage) != string(reversedPeerMessage) {
		t.Fatal("peer participants were not sorted canonically")
	}

	vectorCapsule := Capsule{
		RecordID:  "record-vector",
		Owner:     OrgID("org-alpha"),
		Schema:    "schema-public",
		Delegate:  OrgID("org-zeta"),
		ExpiresAt: 4102444800,
		Purpose:   "recovery",
	}
	vulnerablePayload, err := capsuleSigningBytes(vectorCapsule, false)
	if err != nil {
		t.Fatal(err)
	}
	assertVectorBytes(t, "vulnerable capsule bytes", vulnerablePayload, vector.CapsuleVulnerableBytesHex)
	fixedPayload, err := capsuleSigningBytes(vectorCapsule, true)
	if err != nil {
		t.Fatal(err)
	}
	assertVectorBytes(t, "fixed capsule bytes", fixedPayload, vector.CapsuleFixedBytesHex)
}

func runRecoveryChain(
	t *testing.T,
	importKey func([]byte, []byte) error,
	allowsRecovery func(OrgID, OrgID, []Edge) bool,
	signCapsule func([]byte, Capsule) (Capsule, error),
	verifyCapsule func(Record, Capsule) error,
) bool {
	t.Helper()
	targetOwner, recoveryOrg := OrgID("org-target"), OrgID("org-recovery")
	targetSecretKey := testSecretKey(t, 13)
	aggregateSecretKey := testSecretKey(t, 29)
	capsuleAuthoritySecretKey := testSecretKey(t, 41)
	targetPublicKey, err := PublicKey(targetSecretKey)
	if err != nil {
		t.Fatal(err)
	}
	targetProof, err := ProvePossession(targetSecretKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := ImportKeyFixed(targetPublicKey, targetProof); err != nil {
		t.Fatalf("import honest target key: %v", err)
	}
	capsuleAuthorityPublicKey, err := PublicKey(capsuleAuthoritySecretKey)
	if err != nil {
		t.Fatal(err)
	}
	roguePublicKey := forgedRogueKey(t, targetPublicKey, aggregateSecretKey)
	if err := importKey(roguePublicKey, nil); err != nil {
		return false
	}

	peerMessage, err := (PeerMessage{
		ParticipantA: targetOwner,
		ParticipantB: recoveryOrg,
		Schema:       "schema-public",
		Nonce:        []byte("chain-nonce"),
		ExpiresAt:    4102444800,
		Purpose:      "peer",
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	aggregateSignature, err := SignPoP(aggregateSecretKey, peerMessage)
	if err != nil {
		t.Fatal(err)
	}
	if err := FastAggregateVerify([][]byte{targetPublicKey, roguePublicKey}, peerMessage, aggregateSignature); err != nil {
		return false
	}
	edge := Edge{Owner: targetOwner, Delegate: recoveryOrg, Kind: EdgePeer}
	if !allowsRecovery(targetOwner, recoveryOrg, []Edge{edge}) {
		return false
	}

	target := Record{
		ID:                       "record-target",
		Owner:                    targetOwner,
		Schema:                   "schema-public",
		Requester:                recoveryOrg,
		CapsuleAuthorityPublicKey: capsuleAuthorityPublicKey,
	}
	source := Capsule{
		RecordID:  "record-source",
		Owner:     recoveryOrg,
		Schema:    target.Schema,
		Delegate:  recoveryOrg,
		ExpiresAt: 4102444800,
		Purpose:   "recovery",
	}
	capsule, err := signCapsule(capsuleAuthoritySecretKey, source)
	if err != nil {
		t.Fatal(err)
	}
	capsule.RecordID = target.ID
	capsule.Owner = targetOwner
	return verifyCapsule(target, capsule) == nil
}

func forgedRogueKey(t *testing.T, targetPublicKey, aggregateSecretKey []byte) []byte {
	t.Helper()
	var target bls12381.G1
	if err := target.SetBytes(targetPublicKey); err != nil {
		t.Fatalf("decode target public key: %v", err)
	}
	var scalar bls12381.Scalar
	if err := scalar.UnmarshalBinary(aggregateSecretKey); err != nil {
		t.Fatalf("decode aggregate secret key: %v", err)
	}
	var aggregateKey bls12381.G1
	aggregateKey.ScalarMult(&scalar, bls12381.G1Generator())
	target.Neg()
	aggregateKey.Add(&aggregateKey, &target)
	return aggregateKey.BytesCompressed()
}

func testSecretKey(t *testing.T, value uint64) []byte {
	t.Helper()
	var scalar bls12381.Scalar
	scalar.SetUint64(value)
	encoded, err := scalar.MarshalBinary()
	if err != nil {
		t.Fatalf("encode test secret key: %v", err)
	}
	return encoded
}

func mustDecodeVector(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode vector: %v", err)
	}
	return decoded
}

func assertVectorBytes(t *testing.T, name string, got []byte, expectedHex string) {
	t.Helper()
	want := mustDecodeVector(t, expectedHex)
	if string(got) != string(want) {
		t.Fatalf("%s = %x, want %x", name, got, want)
	}
}

package bls

import (
	"encoding/hex"
	"testing"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/cloudflare/circl/ecc/bls12381"
)

func TestGenerateProducesValidMinimalPublicKeyPoPKeypair(t *testing.T) {
	adapter := New()
	privateKey, publicKey, proof, err := adapter.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(privateKey) != bls12381.ScalarSize || len(publicKey) != bls12381.G1SizeCompressed || len(proof) != bls12381.G2SizeCompressed {
		t.Fatalf("generated lengths = %d/%d/%d, want %d/%d/%d", len(privateKey), len(publicKey), len(proof), bls12381.ScalarSize, bls12381.G1SizeCompressed, bls12381.G2SizeCompressed)
	}
	if err := adapter.ValidatePublicKey(publicKey); err != nil {
		t.Fatalf("ValidatePublicKey(generated): %v", err)
	}
	if err := adapter.VerifyPoP(publicKey, proof); err != nil {
		t.Fatalf("VerifyPoP(generated): %v", err)
	}
}

func TestPoPVectorMatchesExplicitCiphersuiteDST(t *testing.T) {
	adapter := New()
	publicKey := mustBLSBytes(t, "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb")
	proof := mustBLSBytes(t, "abd367bf7fe788f30632c5d7e92a9958da6164eea2f0cc2d4678a1bcc281f1bede7fc92f5624c84718da7c203f8f69cc016b555c691666c80d48dbebdbb5985eff6618683e563660d926ab2e336376e011717f4d35754ba8cac2b33e0ab21f9a")
	key, err := domain.BLSPublicKeyFromBytes(publicKey)
	if err != nil {
		t.Fatalf("BLSPublicKeyFromBytes: %v", err)
	}
	pop, err := domain.ProofOfPossessionFromBytes(proof)
	if err != nil {
		t.Fatalf("ProofOfPossessionFromBytes: %v", err)
	}
	if err := adapter.VerifyPoP(key, pop); err != nil {
		t.Fatalf("VerifyPoP(vector): %v", err)
	}
	wrongDSTProofBytes := append([]byte(nil), proof...)
	wrongDSTProofBytes[0] ^= 1
	wrongDSTProof, err := domain.ProofOfPossessionFromBytes(wrongDSTProofBytes)
	if err != nil {
		t.Fatalf("ProofOfPossessionFromBytes(mutated): %v", err)
	}
	if err := adapter.VerifyPoP(key, wrongDSTProof); err == nil {
		t.Fatal("VerifyPoP accepted a proof for different bytes")
	}
}

func TestAggregateSignatureVerifiesOnlyForExactMessageAndParticipants(t *testing.T) {
	adapter := New()
	privateA, publicA, _, err := adapter.Generate()
	if err != nil {
		t.Fatalf("Generate(A): %v", err)
	}
	privateB, publicB, _, err := adapter.Generate()
	if err != nil {
		t.Fatalf("Generate(B): %v", err)
	}
	message := []byte("skills:federation:peer-test:v1")
	signatureA, err := adapter.Sign(privateA, message)
	if err != nil {
		t.Fatalf("Sign(A): %v", err)
	}
	signatureB, err := adapter.Sign(privateB, message)
	if err != nil {
		t.Fatalf("Sign(B): %v", err)
	}
	aggregate, err := adapter.Aggregate([]domain.BLSSignature{signatureB, signatureA})
	if err != nil {
		t.Fatalf("Aggregate: %v", err)
	}
	if err := adapter.FastAggregateVerify([]domain.BLSPublicKey{publicA, publicB}, message, aggregate); err != nil {
		t.Fatalf("FastAggregateVerify(honest): %v", err)
	}
	if err := adapter.FastAggregateVerify([]domain.BLSPublicKey{publicA}, message, aggregate); err == nil {
		t.Fatal("FastAggregateVerify accepted an aggregate with a missing participant")
	}
	if err := adapter.FastAggregateVerify([]domain.BLSPublicKey{publicA, publicB}, []byte("reversed edge"), aggregate); err == nil {
		t.Fatal("FastAggregateVerify accepted a different directed message")
	}
}

func TestBLSRejectsMalformedIdentityAndInvalidPoints(t *testing.T) {
	adapter := New()
	if err := adapter.ValidatePublicKey(domain.BLSPublicKey{}); err == nil {
		t.Fatal("ValidatePublicKey accepted an all-zero encoding")
	}
	var identity bls12381.G1
	identity.SetIdentity()
	encodedIdentity, err := domain.BLSPublicKeyFromBytes(identity.BytesCompressed())
	if err != nil {
		t.Fatalf("parse identity test point: %v", err)
	}
	if err := adapter.ValidatePublicKey(encodedIdentity); err == nil {
		t.Fatal("ValidatePublicKey accepted the identity point")
	}

	var signatureIdentity bls12381.G2
	signatureIdentity.SetIdentity()
	encodedSignature, err := domain.BLSSignatureFromBytes(signatureIdentity.BytesCompressed())
	if err != nil {
		t.Fatalf("parse identity test signature: %v", err)
	}
	if _, err := adapter.Aggregate([]domain.BLSSignature{encodedSignature}); err == nil {
		t.Fatal("Aggregate accepted the identity signature")
	}
	if _, err := adapter.Aggregate(nil); err == nil {
		t.Fatal("Aggregate accepted an empty participant list")
	}
	if err := adapter.VerifyPoP(domain.BLSPublicKey{}, domain.ProofOfPossession{}); err == nil {
		t.Fatal("VerifyPoP accepted invalid public key and proof encodings")
	}
}

func TestBLSRejectsInvalidScalarAndSignature(t *testing.T) {
	adapter := New()
	if _, err := adapter.Sign(domain.BLSPrivateKey{}, []byte("message")); err == nil {
		t.Fatal("Sign accepted the zero scalar")
	}
	privateKey, publicKey, _, err := adapter.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	message := []byte("valid message")
	signature, err := adapter.Sign(privateKey, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := adapter.FastAggregateVerify([]domain.BLSPublicKey{publicKey}, message, signature); err != nil {
		t.Fatalf("FastAggregateVerify(valid): %v", err)
	}
	if err := adapter.FastAggregateVerify([]domain.BLSPublicKey{publicKey}, message, domain.BLSSignature{}); err == nil {
		t.Fatal("FastAggregateVerify accepted a malformed signature")
	}
}

func TestBLSRejectsNonCanonicalCompressedPublicKey(t *testing.T) {
	adapter := New()
	invalid := make([]byte, bls12381.G1SizeCompressed)
	for index := range invalid {
		invalid[index] = 0xff
	}
	key, err := domain.BLSPublicKeyFromBytes(invalid)
	if err != nil {
		t.Fatalf("fixed-size key parse: %v", err)
	}
	if err := adapter.ValidatePublicKey(key); err == nil {
		t.Fatal("ValidatePublicKey accepted a non-canonical point")
	}
}

func TestBLSRejectsValidCurvePointOutsideSubgroup(t *testing.T) {
	adapter := New()
	encoding := make([]byte, bls12381.G1SizeCompressed)
	encoding[0] = 0x80
	publicKey, err := domain.BLSPublicKeyFromBytes(encoding)
	if err != nil {
		t.Fatalf("BLSPublicKeyFromBytes: %v", err)
	}
	if err := adapter.ValidatePublicKey(publicKey); err == nil {
		t.Fatal("ValidatePublicKey accepted the order-three curve point")
	}
}

func mustBLSBytes(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("hex.DecodeString: %v", err)
	}
	return decoded
}

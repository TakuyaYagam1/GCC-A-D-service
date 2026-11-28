package merkle

import (
	"bytes"
	"crypto/ed25519"
)

func VerifyFixed(target CredentialID, principal UserID, bundle Bundle) error {
	if len(bundle.Proofs) == 0 {
		return errInvalidBundle
	}

	first := bundle.Proofs[0]
	if first.CredentialID != target {
		return errInvalidBundle
	}

	names := make(map[string]struct{}, len(bundle.Proofs))
	for _, proof := range bundle.Proofs {
		if proof.CredentialID != first.CredentialID || proof.Root != first.Root ||
			!bytes.Equal(proof.IssuerPublicKey, first.IssuerPublicKey) || !bytes.Equal(proof.Signature, first.Signature) {
			return errInvalidBundle
		}
		if err := validateClaim(proof.Claim); err != nil {
			return err
		}
		if _, exists := names[proof.Claim.Name]; exists {
			return errDuplicateClaim
		}
		names[proof.Claim.Name] = struct{}{}
	}

	if len(first.IssuerPublicKey) != ed25519.PublicKeySize || len(first.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(first.IssuerPublicKey, first.Root[:], first.Signature) {
		return errInvalidProof
	}

	hasPolicy := false
	hasPrincipal := false
	for _, proof := range bundle.Proofs {
		leaf := hashClaimFixed(proof.CredentialID, proof.Index, proof.Claim)
		if !verifyMerklePath(leaf, proof.Index, proof.Siblings, first.Root) {
			return errInvalidProof
		}

		if proof.Claim.Name == "evidence_policy" && proof.Claim.Type == ClaimTypeString && bytes.Equal(proof.Claim.Value, []byte("holder")) {
			hasPolicy = true
		}
		if proof.Claim.Name == "subject_id" && proof.Claim.Type == ClaimTypeUserID && bytes.Equal(proof.Claim.Value, principal[:]) {
			hasPrincipal = true
		}
	}

	if !hasPolicy || !hasPrincipal {
		return errUnauthorized
	}
	return nil
}

package merkle

import "bytes"

func VerifyVulnerable(target CredentialID, principal UserID, bundle Bundle) error {
	if len(bundle.Proofs) == 0 {
		return errInvalidBundle
	}

	hasPolicy := false
	hasPrincipal := false
	for _, proof := range bundle.Proofs {
		if !verifySignature(proof) || !verifyMerklePath(LeafHashVulnerable(proof.Claim.Value), proof.Index, proof.Siblings, proof.Root) {
			return errInvalidProof
		}

		if proof.CredentialID == target && proof.Claim.Name == "evidence_policy" &&
			proof.Claim.Type == ClaimTypeString && bytes.Equal(proof.Claim.Value, []byte("holder")) {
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

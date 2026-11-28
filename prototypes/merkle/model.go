package merkle

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"unicode/utf8"
)

const claimPurpose = "skills:claim:v1"

var (
	errInvalidBundle  = errors.New("invalid disclosure bundle")
	errInvalidClaim   = errors.New("invalid claim")
	errInvalidProof   = errors.New("invalid disclosure proof")
	errDuplicateClaim = errors.New("duplicate claim name")
	errUnauthorized   = errors.New("disclosure does not authorize the principal")
)

type CredentialID [16]byte

type UserID [16]byte

type ClaimType byte

const (
	ClaimTypeString ClaimType = 1
	ClaimTypeUserID ClaimType = 2
)

type Claim struct {
	Name  string
	Type  ClaimType
	Value []byte
}

type Proof struct {
	CredentialID    CredentialID
	Index           uint32
	Claim           Claim
	Siblings        [][sha256.Size]byte
	Root            [sha256.Size]byte
	IssuerPublicKey ed25519.PublicKey
	Signature       []byte
}

type Bundle struct {
	Proofs []Proof
}

func LeafHashVulnerable(value []byte) [sha256.Size]byte {
	return sha256.Sum256(value)
}

func LeafHashFixed(credentialID CredentialID, index uint32, claim Claim) ([sha256.Size]byte, error) {
	if err := validateClaim(claim); err != nil {
		return [sha256.Size]byte{}, err
	}
	return hashClaimFixed(credentialID, index, claim), nil
}

func validateClaim(claim Claim) error {
	if !utf8.ValidString(claim.Name) || len(claim.Name) > int(^uint16(0)) || uint64(len(claim.Value)) > uint64(^uint32(0)) {
		return errInvalidClaim
	}
	return nil
}

func hashClaimFixed(credentialID CredentialID, index uint32, claim Claim) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = io.WriteString(hash, claimPurpose)
	_, _ = hash.Write(credentialID[:])

	var indexBytes [4]byte
	binary.BigEndian.PutUint32(indexBytes[:], index)
	_, _ = hash.Write(indexBytes[:])

	var nameLength [2]byte
	binary.BigEndian.PutUint16(nameLength[:], uint16(len(claim.Name)))
	_, _ = hash.Write(nameLength[:])
	_, _ = io.WriteString(hash, claim.Name)

	typeTag := [1]byte{byte(claim.Type)}
	_, _ = hash.Write(typeTag[:])

	var valueLength [4]byte
	binary.BigEndian.PutUint32(valueLength[:], uint32(len(claim.Value)))
	_, _ = hash.Write(valueLength[:])
	_, _ = hash.Write(claim.Value)

	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(digest[:0]))
	return digest
}

func verifySignature(proof Proof) bool {
	return len(proof.IssuerPublicKey) == ed25519.PublicKeySize &&
		len(proof.Signature) == ed25519.SignatureSize &&
		ed25519.Verify(proof.IssuerPublicKey, proof.Root[:], proof.Signature)
}

func verifyMerklePath(leaf [sha256.Size]byte, index uint32, siblings [][sha256.Size]byte, root [sha256.Size]byte) bool {
	if len(siblings) > 32 || index>>uint(len(siblings)) != 0 {
		return false
	}

	current := leaf
	for _, sibling := range siblings {
		if index&1 == 0 {
			current = hashPair(current, sibling)
		} else {
			current = hashPair(sibling, current)
		}
		index >>= 1
	}
	return index == 0 && current == root
}

func hashPair(left, right [sha256.Size]byte) [sha256.Size]byte {
	var input [2 * sha256.Size]byte
	copy(input[:sha256.Size], left[:])
	copy(input[sha256.Size:], right[:])
	return sha256.Sum256(input[:])
}

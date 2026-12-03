package bls

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/cloudflare/circl/ecc/bls12381"
)

const (
	signatureDSTPoP = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"
	proofDSTPoP     = "BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"
)

var (
	signatureDSTPoPBytes = []byte(signatureDSTPoP)
	proofDSTPoPBytes     = []byte(proofDSTPoP)
)

type Adapter struct{}

func New() *Adapter {
	return &Adapter{}
}

func (Adapter) Generate() (domain.BLSPrivateKey, domain.BLSPublicKey, domain.ProofOfPossession, error) {
	var privateEncoding [bls12381.ScalarSize]byte
	var private domain.BLSPrivateKey
	var public domain.BLSPublicKey
	var proof domain.ProofOfPossession
	var scalar bls12381.Scalar

	for {
		if _, err := io.ReadFull(rand.Reader, privateEncoding[:]); err != nil {
			return private, public, proof, fmt.Errorf("read BLS private scalar: %w", err)
		}

		if err := scalar.UnmarshalBinary(privateEncoding[:]); err != nil || scalar.IsZero() == 1 {
			continue
		}

		break
	}

	private, err := domain.BLSPrivateKeyFromBytes(privateEncoding[:])

	if err != nil {
		return domain.BLSPrivateKey{}, domain.BLSPublicKey{}, domain.ProofOfPossession{}, err
	}

	publicPoint := new(bls12381.G1)
	publicPoint.ScalarMult(&scalar, bls12381.G1Generator())

	if publicPoint.IsIdentity() {
		return domain.BLSPrivateKey{}, domain.BLSPublicKey{}, domain.ProofOfPossession{}, domain.ErrInvalidFederationKey
	}

	public, err = domain.BLSPublicKeyFromBytes(publicPoint.BytesCompressed())

	if err != nil {
		return domain.BLSPrivateKey{}, domain.BLSPublicKey{}, domain.ProofOfPossession{}, err
	}

	proofBytes, err := signWithScalar(&scalar, public[:], proofDSTPoPBytes)

	if err != nil {
		return domain.BLSPrivateKey{}, domain.BLSPublicKey{}, domain.ProofOfPossession{}, err
	}

	proof, err = domain.ProofOfPossessionFromBytes(proofBytes[:])

	if err != nil {
		return domain.BLSPrivateKey{}, domain.BLSPublicKey{}, domain.ProofOfPossession{}, err
	}

	return private, public, proof, nil
}

func (Adapter) ValidatePublicKey(encoded domain.BLSPublicKey) error {
	_, err := decodePublicKey(encoded)
	return err
}

func (Adapter) VerifyPoP(publicKey domain.BLSPublicKey, proof domain.ProofOfPossession) error {
	decodedPublicKey, err := decodePublicKey(publicKey)

	if err != nil {
		return domain.ErrInvalidFederationProof
	}

	decodedProof, err := decodeSignatureBytes(proof[:])

	if err != nil {
		return domain.ErrInvalidFederationProof
	}

	if err := verify(decodedPublicKey, publicKey[:], decodedProof, proofDSTPoPBytes); err != nil {
		return domain.ErrInvalidFederationProof
	}

	return nil
}

func (Adapter) Sign(privateKey domain.BLSPrivateKey, message []byte) (domain.BLSSignature, error) {
	var signature domain.BLSSignature

	scalar, err := parseSecretKey(privateKey)

	if err != nil {
		return signature, err
	}

	signed, err := signWithScalar(scalar, message, signatureDSTPoPBytes)

	if err != nil {
		return signature, err
	}

	return signed, nil
}

func (Adapter) Aggregate(signatures []domain.BLSSignature) (domain.BLSSignature, error) {
	var encoded domain.BLSSignature

	if len(signatures) == 0 {
		return encoded, domain.ErrInvalidFederationProof
	}

	aggregate := new(bls12381.G2)
	aggregate.SetIdentity()

	for _, signatureEncoding := range signatures {
		signature, err := decodeSignature(signatureEncoding)

		if err != nil {
			return encoded, domain.ErrInvalidFederationProof
		}

		aggregate.Add(aggregate, signature)
	}

	if aggregate.IsIdentity() {
		return encoded, domain.ErrInvalidFederationProof
	}

	return domain.BLSSignatureFromBytes(aggregate.BytesCompressed())
}

func (Adapter) FastAggregateVerify(publicKeys []domain.BLSPublicKey, message []byte, signature domain.BLSSignature) error {
	if len(publicKeys) == 0 {
		return domain.ErrInvalidFederationProof
	}

	aggregateKey := new(bls12381.G1)
	aggregateKey.SetIdentity()

	for _, keyEncoding := range publicKeys {
		publicKey, err := decodePublicKey(keyEncoding)

		if err != nil {
			return domain.ErrInvalidFederationProof
		}

		aggregateKey.Add(aggregateKey, publicKey)
	}

	if aggregateKey.IsIdentity() {
		return domain.ErrInvalidFederationProof
	}

	decodedSignature, err := decodeSignature(signature)

	if err != nil {
		return domain.ErrInvalidFederationProof
	}

	if err := verify(aggregateKey, message, decodedSignature, signatureDSTPoPBytes); err != nil {
		return domain.ErrInvalidFederationProof
	}

	return nil
}

func parseSecretKey(encoded domain.BLSPrivateKey) (*bls12381.Scalar, error) {
	secret := new(bls12381.Scalar)

	if err := secret.UnmarshalBinary(encoded[:]); err != nil || secret.IsZero() == 1 {
		return nil, domain.ErrInvalidFederationKey
	}

	return secret, nil
}

func decodePublicKey(encoded domain.BLSPublicKey) (*bls12381.G1, error) {
	publicKey := new(bls12381.G1)

	if err := publicKey.SetBytes(encoded[:]); err != nil || publicKey.IsIdentity() {
		return nil, domain.ErrInvalidFederationKey
	}

	if !bytes.Equal(publicKey.BytesCompressed(), encoded[:]) {
		return nil, domain.ErrInvalidFederationKey
	}

	return publicKey, nil
}

func decodeSignature(encoded domain.BLSSignature) (*bls12381.G2, error) {
	return decodeSignatureBytes(encoded[:])
}

func decodeSignatureBytes(encoded []byte) (*bls12381.G2, error) {
	if len(encoded) != bls12381.G2SizeCompressed {
		return nil, domain.ErrInvalidFederationProof
	}

	signature := new(bls12381.G2)

	if err := signature.SetBytes(encoded); err != nil || signature.IsIdentity() {
		return nil, domain.ErrInvalidFederationProof
	}

	if !bytes.Equal(signature.BytesCompressed(), encoded) {
		return nil, domain.ErrInvalidFederationProof
	}

	return signature, nil
}

func signWithScalar(secret *bls12381.Scalar, message, dst []byte) (domain.BLSSignature, error) {
	var signatureEncoding domain.BLSSignature

	hashed := new(bls12381.G2)
	hashed.Hash(message, dst)
	signature := new(bls12381.G2)
	signature.ScalarMult(secret, hashed)

	if signature.IsIdentity() {
		return signatureEncoding, domain.ErrInvalidFederationKey
	}

	return domain.BLSSignatureFromBytes(signature.BytesCompressed())
}

func verify(
	publicKey *bls12381.G1,
	message []byte,
	signature *bls12381.G2,
	dst []byte,
) error {
	hashed := new(bls12381.G2)
	hashed.Hash(message, dst)
	left := bls12381.Pair(publicKey, hashed)
	right := bls12381.Pair(bls12381.G1Generator(), signature)

	if !left.IsEqual(right) {
		return errors.New("invalid BLS signature")
	}

	return nil
}

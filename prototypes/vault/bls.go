package vault

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/ecc/bls12381"
)

const (
	SignatureDSTBasic = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"
	SignatureDSTPoP   = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"
	ProofDSTPoP       = "BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"
)

var (
	errInvalidSecretKey = errors.New("invalid secret key")
	errInvalidPublicKey = errors.New("invalid public key")
	errInvalidSignature = errors.New("invalid signature")
	errInvalidProof     = errors.New("invalid proof of possession")

	signatureDSTBasicBytes = []byte(SignatureDSTBasic)
	signatureDSTPoPBytes   = []byte(SignatureDSTPoP)
	proofDSTPoPBytes       = []byte(ProofDSTPoP)
)

func PublicKey(secretKey []byte) ([]byte, error) {
	secret, err := parseSecretKey(secretKey)
	if err != nil {
		return nil, err
	}
	publicKey := new(bls12381.G1)
	publicKey.ScalarMult(secret, bls12381.G1Generator())
	if publicKey.IsIdentity() {
		return nil, errInvalidSecretKey
	}
	return publicKey.BytesCompressed(), nil
}

func SignBasic(secretKey, message []byte) ([]byte, error) {
	return sign(secretKey, message, signatureDSTBasicBytes)
}

func SignPoP(secretKey, message []byte) ([]byte, error) {
	return sign(secretKey, message, signatureDSTPoPBytes)
}

func ProvePossession(secretKey []byte) ([]byte, error) {
	publicKey, err := PublicKey(secretKey)
	if err != nil {
		return nil, err
	}
	return sign(secretKey, publicKey, proofDSTPoPBytes)
}

func VerifyBasic(publicKey, message, signature []byte) error {
	return verify(publicKey, message, signature, signatureDSTBasicBytes)
}

func VerifyPoP(publicKey, message, signature []byte) error {
	return verify(publicKey, message, signature, signatureDSTPoPBytes)
}

func VerifyProofOfPossession(publicKey, proof []byte) error {
	if err := verify(publicKey, publicKey, proof, proofDSTPoPBytes); err != nil {
		return fmt.Errorf("%w: %v", errInvalidProof, err)
	}
	return nil
}

func ImportKeyVulnerable(publicKey, proofOfPossession []byte) error {
	return validatePublicKey(publicKey)
}

func ImportKeyFixed(publicKey, proofOfPossession []byte) error {
	return VerifyProofOfPossession(publicKey, proofOfPossession)
}

func AggregatePublicKeys(publicKeys [][]byte) ([]byte, error) {
	if len(publicKeys) == 0 {
		return nil, errInvalidPublicKey
	}
	aggregate := new(bls12381.G1)
	aggregate.SetIdentity()
	for _, encoded := range publicKeys {
		publicKey, err := decodePublicKey(encoded)
		if err != nil {
			return nil, err
		}
		aggregate.Add(aggregate, publicKey)
	}
	if aggregate.IsIdentity() {
		return nil, errInvalidPublicKey
	}
	return aggregate.BytesCompressed(), nil
}

func AggregateSignatures(signatures ...[]byte) ([]byte, error) {
	if len(signatures) == 0 {
		return nil, errInvalidSignature
	}
	aggregate := new(bls12381.G2)
	aggregate.SetIdentity()
	for _, encoded := range signatures {
		signature, err := decodeSignature(encoded)
		if err != nil {
			return nil, err
		}
		aggregate.Add(aggregate, signature)
	}
	if aggregate.IsIdentity() {
		return nil, errInvalidSignature
	}
	return aggregate.BytesCompressed(), nil
}

func FastAggregateVerify(publicKeys [][]byte, message, signature []byte) error {
	if len(publicKeys) == 0 {
		return errInvalidPublicKey
	}
	publicKey, err := AggregatePublicKeys(publicKeys)
	if err != nil {
		return err
	}
	return verify(publicKey, message, signature, signatureDSTPoPBytes)
}

func sign(secretKey, message, dst []byte) ([]byte, error) {
	secret, err := parseSecretKey(secretKey)
	if err != nil {
		return nil, err
	}
	hashed := new(bls12381.G2)
	hashed.Hash(message, dst)
	signature := new(bls12381.G2)
	signature.ScalarMult(secret, hashed)
	if signature.IsIdentity() {
		return nil, errInvalidSecretKey
	}
	return signature.BytesCompressed(), nil
}

func parseSecretKey(encoded []byte) (*bls12381.Scalar, error) {
	if len(encoded) != bls12381.ScalarSize {
		return nil, errInvalidSecretKey
	}
	secret := new(bls12381.Scalar)
	if err := secret.UnmarshalBinary(encoded); err != nil || secret.IsZero() == 1 {
		return nil, errInvalidSecretKey
	}
	return secret, nil
}

func validatePublicKey(encoded []byte) error {
	_, err := decodePublicKey(encoded)
	return err
}

func decodePublicKey(encoded []byte) (*bls12381.G1, error) {
	if len(encoded) != bls12381.G1SizeCompressed {
		return nil, errInvalidPublicKey
	}
	publicKey := new(bls12381.G1)
	if err := publicKey.SetBytes(encoded); err != nil || publicKey.IsIdentity() {
		return nil, errInvalidPublicKey
	}
	if !bytes.Equal(publicKey.BytesCompressed(), encoded) {
		return nil, errInvalidPublicKey
	}
	return publicKey, nil
}

func decodeSignature(encoded []byte) (*bls12381.G2, error) {
	if len(encoded) != bls12381.G2SizeCompressed {
		return nil, errInvalidSignature
	}
	signature := new(bls12381.G2)
	if err := signature.SetBytes(encoded); err != nil || signature.IsIdentity() {
		return nil, errInvalidSignature
	}
	if !bytes.Equal(signature.BytesCompressed(), encoded) {
		return nil, errInvalidSignature
	}
	return signature, nil
}

func verify(publicKey, message, signature, dst []byte) error {
	decodedPublicKey, err := decodePublicKey(publicKey)
	if err != nil {
		return err
	}
	decodedSignature, err := decodeSignature(signature)
	if err != nil {
		return err
	}
	hashed := new(bls12381.G2)
	hashed.Hash(message, dst)
	left := bls12381.Pair(decodedPublicKey, hashed)
	right := bls12381.Pair(bls12381.G1Generator(), decodedSignature)
	if !left.IsEqual(right) {
		return errInvalidSignature
	}
	return nil
}

package vault

import (
	"encoding/binary"
	"errors"
	"time"
)

const capsuleMessageDomain = "skills:vault-capsule:v1\x00"
const capsulePurposeRecovery = "recovery"

type Record struct {
	ID        string
	Owner     OrgID
	Schema    string
	Requester OrgID
	// CapsuleAuthorityPublicKey is the persisted key for capsule signatures.
	CapsuleAuthorityPublicKey []byte
}

type Capsule struct {
	RecordID        string
	Owner           OrgID
	Schema          string
	Delegate        OrgID
	ExpiresAt       uint64
	Purpose         string
	Signature       []byte
}

func SignCapsuleVulnerable(secretKey []byte, capsule Capsule) (Capsule, error) {
	return signCapsule(secretKey, capsule, false)
}

func SignCapsuleFixed(secretKey []byte, capsule Capsule) (Capsule, error) {
	return signCapsule(secretKey, capsule, true)
}

func VerifyCapsuleVulnerable(target Record, capsule Capsule) error {
	return verifyCapsule(target, capsule, false)
}

func VerifyCapsuleFixed(target Record, capsule Capsule) error {
	return verifyCapsule(target, capsule, true)
}

func signCapsule(secretKey []byte, capsule Capsule, bindIdentity bool) (Capsule, error) {
	payload, err := capsuleSigningBytes(capsule, bindIdentity)
	if err != nil {
		return Capsule{}, err
	}
	signature, err := SignPoP(secretKey, payload)
	if err != nil {
		return Capsule{}, err
	}
	capsule.Signature = signature
	return capsule, nil
}

func verifyCapsule(target Record, capsule Capsule, bindIdentity bool) error {
	if target.ID == "" || target.Owner == "" || target.Schema == "" || target.Requester == "" || len(target.CapsuleAuthorityPublicKey) == 0 {
		return errors.New("target record, requester, or capsule authority is incomplete")
	}
	if capsule.Schema != target.Schema || capsule.Delegate != target.Requester || capsule.Purpose != capsulePurposeRecovery {
		return errors.New("capsule scope does not match recovery request")
	}
	if capsule.ExpiresAt <= uint64(time.Now().Unix()) {
		return errors.New("capsule has expired")
	}
	if bindIdentity && (capsule.RecordID != target.ID || capsule.Owner != target.Owner) {
		return errors.New("capsule is bound to a different record or owner")
	}
	payload, err := capsuleSigningBytes(capsule, bindIdentity)
	if err != nil {
		return err
	}
	return VerifyPoP(target.CapsuleAuthorityPublicKey, payload, capsule.Signature)
}

func capsuleSigningBytes(capsule Capsule, bindIdentity bool) ([]byte, error) {
	if capsule.RecordID == "" || capsule.Owner == "" || capsule.Schema == "" || capsule.Delegate == "" || capsule.ExpiresAt == 0 || capsule.Purpose == "" {
		return nil, errors.New("capsule is missing a required field")
	}
	capacity := len(capsuleMessageDomain) + 3*4 + 8 +
		len(capsule.Schema) + len(capsule.Delegate) + len(capsule.Purpose)
	if bindIdentity {
		capacity += 2*4 + len(capsule.RecordID) + len(capsule.Owner)
	}
	encoded := make([]byte, 0, capacity)
	encoded = append(encoded, capsuleMessageDomain...)
	var err error
	if bindIdentity {
		encoded, err = appendStringField(encoded, capsule.RecordID)
		if err != nil {
			return nil, err
		}
		encoded, err = appendStringField(encoded, string(capsule.Owner))
		if err != nil {
			return nil, err
		}
	}
	encoded, err = appendStringField(encoded, capsule.Schema)
	if err != nil {
		return nil, err
	}
	encoded, err = appendStringField(encoded, string(capsule.Delegate))
	if err != nil {
		return nil, err
	}
	var expiry [8]byte
	binary.BigEndian.PutUint64(expiry[:], capsule.ExpiresAt)
	encoded = append(encoded, expiry[:]...)
	encoded, err = appendStringField(encoded, capsule.Purpose)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

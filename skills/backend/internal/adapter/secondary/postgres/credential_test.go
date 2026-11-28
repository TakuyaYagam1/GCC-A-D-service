package postgres

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
)

func TestCredentialSigningKeyFromBytesValidatesPersistedPair(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if _, err := credentialSigningKeyFromBytes(privateKey, publicKey); err != nil {
		t.Fatalf("credentialSigningKeyFromBytes(valid pair) error = %v", err)
	}
	mismatched := append(ed25519.PublicKey(nil), publicKey...)
	mismatched[0] ^= 0xff
	if _, err := credentialSigningKeyFromBytes(privateKey, mismatched); !errors.Is(err, errInvalidCredentialSigningKey) {
		t.Fatalf("credentialSigningKeyFromBytes(mismatched pair) error = %v, want errInvalidCredentialSigningKey", err)
	}
}

func TestEvidenceGrantTokenHashStoresOnlyCanonicalTokenDigest(t *testing.T) {
	raw := bytes.Repeat([]byte{0x42}, 32)
	token := base64.RawURLEncoding.EncodeToString(raw)
	got, err := evidenceGrantTokenHash(token)
	if err != nil {
		t.Fatalf("evidenceGrantTokenHash(valid token) error = %v", err)
	}
	if want := sha256.Sum256(raw); got != want {
		t.Fatalf("evidenceGrantTokenHash() = %x, want SHA-256(raw token) %x", got, want)
	}
}

func TestEvidenceGrantTokenHashRejectsNoncanonicalAndWrongLength(t *testing.T) {
	validRaw := bytes.Repeat([]byte{0x42}, 32)
	validToken := base64.RawURLEncoding.EncodeToString(validRaw)
	tests := []struct {
		name  string
		token string
	}{
		{name: "padded", token: validToken + "="},
		{name: "short", token: base64.RawURLEncoding.EncodeToString(validRaw[:31])},
		{name: "invalid encoding", token: "not a token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := evidenceGrantTokenHash(tt.token); !errors.Is(err, errInvalidEvidenceGrantToken) {
				t.Fatalf("evidenceGrantTokenHash() error = %v, want errInvalidEvidenceGrantToken", err)
			}
		})
	}
}

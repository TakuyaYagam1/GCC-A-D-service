package postgres

import (
	"crypto/ed25519"
	"testing"
)

func TestStoredAccessKeyIsValidated(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if _, err := accessKeyFromBytes(privateKey, publicKey); err != nil {
		t.Fatalf("accessKeyFromBytes(valid pair): %v", err)
	}
	wrongPublicKey := append(ed25519.PublicKey(nil), publicKey...)
	wrongPublicKey[0] ^= 0xff
	if _, err := accessKeyFromBytes(privateKey, wrongPublicKey); err == nil {
		t.Fatal("accessKeyFromBytes accepted a mismatched key pair")
	}
}

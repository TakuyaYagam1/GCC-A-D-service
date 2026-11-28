package password

import (
	"errors"
	"strings"
	"testing"

	"github.com/TakuyaYagam1/skills/internal/domain"
)

func TestHashAndVerify(t *testing.T) {
	hasher := New()
	password := "correct horse battery staple"
	hash, err := hasher.Hash(password)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(string(hash), "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("hash does not use the configured Argon2id parameters: %q", hash)
	}
	if err := hasher.Verify(hash, password); err != nil {
		t.Fatalf("Verify correct password: %v", err)
	}
	if err := hasher.Verify(hash, "different password"); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("Verify wrong password error = %v, want ErrInvalidCredentials", err)
	}
}

func TestVerifyRejectsMalformedHashWithoutExpensiveParameters(t *testing.T) {
	malformed := domain.PasswordHash("$argon2id$v=19$m=4294967295,t=999999,p=255$bad$bad")
	if err := New().Verify(malformed, "correct horse battery staple"); err == nil {
		t.Fatal("Verify accepted malformed or unbounded Argon2 parameters")
	}
}

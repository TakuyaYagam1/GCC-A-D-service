package outbound

import (
	"context"

	"github.com/TakuyaYagam1/skills/internal/domain"
)

// UserRepository persists and retrieves normalized user identities.
type UserRepository interface {
	Create(context.Context, domain.Username, domain.PasswordHash) (domain.User, error)
	ByUsername(context.Context, domain.Username) (domain.User, error)
	ByID(context.Context, domain.UserID) (domain.User, error)
}

// PasswordHasher hashes registration passwords and verifies stored hashes.
type PasswordHasher interface {
	Hash(string) (domain.PasswordHash, error)
	Verify(domain.PasswordHash, string) error
}

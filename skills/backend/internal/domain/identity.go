package domain

import (
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

var (
	ErrInvalidUsername = errors.New("domain: invalid username")
	ErrInvalidPassword = errors.New("domain: invalid password")
	ErrUserNotFound = errors.New("domain: user not found")
	ErrUsernameConflict = errors.New("domain: username conflict")
)

// UserID identifies a registered user.
type UserID uuid.UUID

// String returns the canonical UUID representation.
func (id UserID) String() string {
	return uuid.UUID(id).String()
}

// ParseUserID parses a canonical user identifier.
func ParseUserID(value string) (UserID, error) {
	id, err := uuid.Parse(value)
	if err != nil {
		return UserID{}, err
	}
	return UserID(id), nil
}

// Username is the normalized ASCII login name.
type Username string

// NormalizeUsername trims surrounding whitespace, lowercases ASCII letters, and validates the login name.
func NormalizeUsername(value string) (Username, error) {
	value = strings.TrimSpace(value)
	if len(value) < 3 || len(value) > 64 {
		return "", ErrInvalidUsername
	}

	normalized := []byte(value)
	for index, character := range normalized {
		if character >= 'A' && character <= 'Z' {
			normalized[index] = character + ('a' - 'A')
			character = normalized[index]
		}
		valid := character >= 'a' && character <= 'z' || character >= '0' && character <= '9'
		if index > 0 {
			valid = valid || character == '.' || character == '_' || character == '-'
		}
		if !valid {
			return "", ErrInvalidUsername
		}
	}
	return Username(normalized), nil
}

// ValidatePassword enforces the registration password bounds without trimming the password.
func ValidatePassword(value string) error {
	if len(value) < 12 || len(value) > 128 || !utf8.ValidString(value) || strings.TrimSpace(value) == "" {
		return ErrInvalidPassword
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return ErrInvalidPassword
		}
	}
	return nil
}

// PasswordHash is an encoded one-way password hash.
type PasswordHash string

// User is the persisted identity used by authentication and feature use cases.
type User struct {
	ID           UserID
	Username     Username
	PasswordHash PasswordHash
	CreatedAt    time.Time
}

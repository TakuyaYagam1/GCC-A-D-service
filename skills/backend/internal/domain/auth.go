package domain

import (
	"crypto/ed25519"
	"errors"
	"time"
)

var (
	ErrInvalidCredentials = errors.New("domain: invalid credentials")
	ErrInvalidAccessToken = errors.New("domain: invalid access token")
	ErrInvalidRefreshToken = errors.New("domain: invalid refresh token")
	ErrInvalidPasswordHash = errors.New("domain: invalid password hash")
	ErrSessionNotFound = errors.New("domain: session not found")
	ErrSessionExpired = errors.New("domain: session expired")
	ErrSessionRevoked = errors.New("domain: session revoked")
	ErrSessionConflict = errors.New("domain: session conflict")
)

// TokenHash is the SHA-256 digest of an opaque token.
type TokenHash [32]byte

// AccessKey is the persisted Ed25519 key pair used only for access JWTs.
type AccessKey struct {
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
}

// Principal is the authenticated identity supplied to downstream use cases.
type Principal struct {
	UserID UserID
}

// Session contains the one-time refresh token and its associated short-lived access token.
type Session struct {
	User             User
	AccessToken      string
	RefreshToken     string
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
	AccessTokenTTL   time.Duration
	RefreshTokenTTL  time.Duration
}

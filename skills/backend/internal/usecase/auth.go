package usecase

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/golang-jwt/jwt/v5"
)

const (
	AccessTokenLifetime  = 5 * time.Minute
	RefreshTokenLifetime = 30 * 24 * time.Hour
	accessTokenIssuer    = "skills-service"
	refreshTokenBytes    = 32
	accessTokenIDBytes   = 16
)

// Clock supplies the current time for authentication decisions.
type Clock interface {
	Now() time.Time
}

// AuthDependencies are the outbound adapters and deterministic sources used by authentication.
type AuthDependencies struct {
	Users          outbound.UserRepository
	Sessions       outbound.SessionStore
	AccessKeys     outbound.AccessKeyStore
	Passwords      outbound.PasswordHasher
	Clock          Clock
	Tokens         io.Reader
	AccessTokenTTL time.Duration
}

// Auth implements user registration, access JWTs, and rotating refresh sessions.
type Auth struct {
	users          outbound.UserRepository
	sessions       outbound.SessionStore
	accessKeys     outbound.AccessKeyStore
	passwords      outbound.PasswordHasher
	clock          Clock
	tokens         io.Reader
	accessTokenTTL time.Duration
}

// NewAuth validates and wires authentication dependencies.
func NewAuth(dependencies AuthDependencies) (*Auth, error) {
	if dependencies.Users == nil || dependencies.Sessions == nil || dependencies.AccessKeys == nil || dependencies.Passwords == nil || dependencies.Clock == nil || dependencies.Tokens == nil {
		return nil, errors.New("authentication dependencies are required")
	}
	if dependencies.AccessTokenTTL != AccessTokenLifetime {
		return nil, fmt.Errorf("access token lifetime must be %s", AccessTokenLifetime)
	}
	return &Auth{
		users:          dependencies.Users,
		sessions:       dependencies.Sessions,
		accessKeys:     dependencies.AccessKeys,
		passwords:      dependencies.Passwords,
		clock:          dependencies.Clock,
		tokens:         dependencies.Tokens,
		accessTokenTTL: dependencies.AccessTokenTTL,
	}, nil
}

// Initialize loads or creates the persisted access signing key before the service accepts requests.
func (a *Auth) Initialize(ctx context.Context) error {
	key, err := a.accessKeys.Current(ctx)
	if err != nil {
		return fmt.Errorf("load access signing key: %w", err)
	}
	if err := validateAccessKey(key); err != nil {
		return fmt.Errorf("validate access signing key: %w", err)
	}
	return nil
}

// Register creates a normalized user with an Argon2id password hash.
func (a *Auth) Register(ctx context.Context, username, password string) (domain.User, error) {
	normalized, err := domain.NormalizeUsername(username)
	if err != nil {
		return domain.User{}, err
	}
	if err := domain.ValidatePassword(password); err != nil {
		return domain.User{}, err
	}
	passwordHash, err := a.passwords.Hash(password)
	if err != nil {
		return domain.User{}, fmt.Errorf("hash password: %w", err)
	}
	user, err := a.users.Create(ctx, normalized, passwordHash)
	if err != nil {
		if errors.Is(err, domain.ErrUsernameConflict) {
			return domain.User{}, domain.ErrUsernameConflict
		}
		return domain.User{}, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

// Login verifies credentials and creates independent access and refresh tokens.
func (a *Auth) Login(ctx context.Context, username, password string) (domain.Session, error) {
	normalized, err := domain.NormalizeUsername(username)
	if err != nil {
		return domain.Session{}, domain.ErrInvalidCredentials
	}
	if err := domain.ValidatePassword(password); err != nil {
		return domain.Session{}, domain.ErrInvalidCredentials
	}

	user, err := a.users.ByUsername(ctx, normalized)
	if errors.Is(err, domain.ErrUserNotFound) {
		if _, hashErr := a.passwords.Hash(password); hashErr != nil {
			return domain.Session{}, fmt.Errorf("verify credentials: %w", hashErr)
		}
		return domain.Session{}, domain.ErrInvalidCredentials
	}
	if err != nil {
		return domain.Session{}, fmt.Errorf("load user: %w", err)
	}
	if err := a.passwords.Verify(user.PasswordHash, password); err != nil {
		if errors.Is(err, domain.ErrInvalidCredentials) || errors.Is(err, domain.ErrInvalidPasswordHash) {
			return domain.Session{}, domain.ErrInvalidCredentials
		}
		return domain.Session{}, fmt.Errorf("verify password: %w", err)
	}
	return a.createSession(ctx, user)
}

// Refresh rotates a valid opaque refresh token and returns its replacement once.
func (a *Auth) Refresh(ctx context.Context, token string) (domain.Session, error) {
	oldHash, err := hashRefreshToken(token)
	if err != nil {
		return domain.Session{}, domain.ErrInvalidRefreshToken
	}
	refreshToken, newHash, err := a.newRefreshToken()
	if err != nil {
		return domain.Session{}, fmt.Errorf("generate refresh token: %w", err)
	}
	key, err := a.accessKeys.Current(ctx)
	if err != nil {
		return domain.Session{}, fmt.Errorf("load access signing key: %w", err)
	}
	if err := validateAccessKey(key); err != nil {
		return domain.Session{}, fmt.Errorf("validate access signing key: %w", err)
	}
	jti, err := a.newAccessTokenID()
	if err != nil {
		return domain.Session{}, fmt.Errorf("generate access token id: %w", err)
	}

	now := a.clock.Now().UTC().Truncate(time.Second)
	refreshExpiresAt := now.Add(RefreshTokenLifetime)
	userID, err := a.sessions.Rotate(ctx, oldHash, newHash, refreshExpiresAt)
	if err != nil {
		return domain.Session{}, fmt.Errorf("rotate refresh session: %w", err)
	}
	user, err := a.users.ByID(ctx, userID)
	if err != nil {
		return domain.Session{}, fmt.Errorf("load session user: %w", err)
	}
	accessToken, accessExpiresAt, err := a.signAccessToken(user.ID, key, now, jti)
	if err != nil {
		return domain.Session{}, fmt.Errorf("sign access token: %w", err)
	}
	return domain.Session{
		User:             user,
		AccessToken:      accessToken,
		RefreshToken:     refreshToken,
		AccessExpiresAt:  accessExpiresAt,
		RefreshExpiresAt: refreshExpiresAt,
		AccessTokenTTL:   a.accessTokenTTL,
		RefreshTokenTTL:  RefreshTokenLifetime,
	}, nil
}

// Logout revokes the refresh session represented by the presented token.
func (a *Auth) Logout(ctx context.Context, token string) error {
	hash, err := hashRefreshToken(token)
	if err != nil {
		return domain.ErrInvalidRefreshToken
	}
	if err := a.sessions.Revoke(ctx, hash); err != nil {
		return fmt.Errorf("revoke refresh session: %w", err)
	}
	return nil
}

// Authenticate verifies an access JWT and returns its explicit user principal.
func (a *Auth) Authenticate(ctx context.Context, token string) (domain.Principal, error) {
	key, err := a.accessKeys.Current(ctx)
	if err != nil {
		return domain.Principal{}, fmt.Errorf("load access signing key: %w", err)
	}
	if err := validateAccessKey(key); err != nil {
		return domain.Principal{}, fmt.Errorf("validate access signing key: %w", err)
	}
	principal, err := a.parseAccessToken(token, key.PublicKey)
	if err != nil {
		return domain.Principal{}, domain.ErrInvalidAccessToken
	}
	return principal, nil
}

// User returns one user for an already-verified principal.
func (a *Auth) User(ctx context.Context, id domain.UserID) (domain.User, error) {
	user, err := a.users.ByID(ctx, id)
	if err != nil {
		return domain.User{}, fmt.Errorf("load user: %w", err)
	}
	return user, nil
}

func (a *Auth) createSession(ctx context.Context, user domain.User) (domain.Session, error) {
	key, err := a.accessKeys.Current(ctx)
	if err != nil {
		return domain.Session{}, fmt.Errorf("load access signing key: %w", err)
	}
	if err := validateAccessKey(key); err != nil {
		return domain.Session{}, fmt.Errorf("validate access signing key: %w", err)
	}
	refreshToken, tokenHash, err := a.newRefreshToken()
	if err != nil {
		return domain.Session{}, fmt.Errorf("generate refresh token: %w", err)
	}
	jti, err := a.newAccessTokenID()
	if err != nil {
		return domain.Session{}, fmt.Errorf("generate access token id: %w", err)
	}
	now := a.clock.Now().UTC().Truncate(time.Second)
	accessToken, accessExpiresAt, err := a.signAccessToken(user.ID, key, now, jti)
	if err != nil {
		return domain.Session{}, fmt.Errorf("sign access token: %w", err)
	}
	refreshExpiresAt := now.Add(RefreshTokenLifetime)
	if err := a.sessions.Create(ctx, user.ID, tokenHash, refreshExpiresAt); err != nil {
		return domain.Session{}, fmt.Errorf("create refresh session: %w", err)
	}
	return domain.Session{
		User:             user,
		AccessToken:      accessToken,
		RefreshToken:     refreshToken,
		AccessExpiresAt:  accessExpiresAt,
		RefreshExpiresAt: refreshExpiresAt,
		AccessTokenTTL:   a.accessTokenTTL,
		RefreshTokenTTL:  RefreshTokenLifetime,
	}, nil
}

func (a *Auth) newRefreshToken() (string, domain.TokenHash, error) {
	raw, err := a.randomBytes(refreshTokenBytes)
	if err != nil {
		return "", domain.TokenHash{}, err
	}
	value := base64.RawURLEncoding.EncodeToString(raw)
	return value, domain.TokenHash(sha256.Sum256(raw)), nil
}

func (a *Auth) newAccessTokenID() (string, error) {
	raw, err := a.randomBytes(accessTokenIDBytes)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (a *Auth) randomBytes(size int) ([]byte, error) {
	value := make([]byte, size)
	if _, err := io.ReadFull(a.tokens, value); err != nil {
		return nil, err
	}
	return value, nil
}

func (a *Auth) signAccessToken(userID domain.UserID, key domain.AccessKey, issuedAt time.Time, jti string) (string, time.Time, error) {
	expiresAt := issuedAt.Add(a.accessTokenTTL)
	claims := accessClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer:    accessTokenIssuer,
		Subject:   userID.String(),
		IssuedAt:  jwt.NewNumericDate(issuedAt),
		ExpiresAt: jwt.NewNumericDate(expiresAt),
		ID:        jti,
	}}
	accessToken := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	accessToken.Header["typ"] = "JWT"
	signed, err := accessToken.SignedString(key.PrivateKey)
	if err != nil {
		return "", time.Time{}, err
	}
	return signed, expiresAt, nil
}

func (a *Auth) parseAccessToken(value string, publicKey ed25519.PublicKey) (domain.Principal, error) {
	var claims accessClaims
	now := a.clock.Now()
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(accessTokenIssuer),
		jwt.WithIssuedAt(),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	token, err := parser.ParseWithClaims(value, &claims, func(token *jwt.Token) (any, error) {
		if token.Method.Alg() != jwt.SigningMethodEdDSA.Alg() || len(token.Header) != 2 || token.Header["typ"] != "JWT" {
			return nil, domain.ErrInvalidAccessToken
		}
		return publicKey, nil
	})
	if err != nil || token == nil || !token.Valid {
		return domain.Principal{}, domain.ErrInvalidAccessToken
	}
	if claims.Issuer != accessTokenIssuer || claims.Subject == "" || claims.IssuedAt == nil || claims.ExpiresAt == nil || claims.ID == "" {
		return domain.Principal{}, domain.ErrInvalidAccessToken
	}
	issuedAt := claims.IssuedAt.Time.UTC().Truncate(time.Second)
	expiresAt := claims.ExpiresAt.Time.UTC().Truncate(time.Second)
	if !expiresAt.Equal(issuedAt.Add(a.accessTokenTTL)) || issuedAt.After(now) {
		return domain.Principal{}, domain.ErrInvalidAccessToken
	}
	userID, err := domain.ParseUserID(claims.Subject)
	if err != nil || userID.String() != claims.Subject {
		return domain.Principal{}, domain.ErrInvalidAccessToken
	}
	jti, err := base64.RawURLEncoding.DecodeString(claims.ID)
	if err != nil || len(jti) != accessTokenIDBytes || base64.RawURLEncoding.EncodeToString(jti) != claims.ID {
		return domain.Principal{}, domain.ErrInvalidAccessToken
	}
	return domain.Principal{UserID: userID}, nil
}

func hashRefreshToken(value string) (domain.TokenHash, error) {
	if len(value) != base64.RawURLEncoding.EncodedLen(refreshTokenBytes) {
		return domain.TokenHash{}, domain.ErrInvalidRefreshToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != refreshTokenBytes || base64.RawURLEncoding.EncodeToString(raw) != value {
		return domain.TokenHash{}, domain.ErrInvalidRefreshToken
	}
	return domain.TokenHash(sha256.Sum256(raw)), nil
}

func validateAccessKey(key domain.AccessKey) error {
	if len(key.PrivateKey) != ed25519.PrivateKeySize || len(key.PublicKey) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 key size")
	}
	derived, ok := key.PrivateKey.Public().(ed25519.PublicKey)
	if !ok || subtle.ConstantTimeCompare(derived, key.PublicKey) != 1 {
		return errors.New("Ed25519 key pair does not match")
	}
	return nil
}

type accessClaims struct {
	jwt.RegisteredClaims
}

func (claims *accessClaims) UnmarshalJSON(value []byte) error {
	if err := validateAccessClaimFields(value); err != nil {
		return err
	}
	return json.Unmarshal(value, &claims.RegisteredClaims)
}

func validateAccessClaimFields(value []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(value))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return domain.ErrInvalidAccessToken
	}
	allowed := map[string]struct{}{"sub": {}, "iat": {}, "exp": {}, "iss": {}, "jti": {}}
	seen := make(map[string]struct{}, len(allowed))
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return domain.ErrInvalidAccessToken
		}
		key, ok := keyToken.(string)
		if !ok {
			return domain.ErrInvalidAccessToken
		}
		if _, ok := allowed[key]; !ok {
			return domain.ErrInvalidAccessToken
		}
		if _, exists := seen[key]; exists {
			return domain.ErrInvalidAccessToken
		}
		seen[key] = struct{}{}
		var field json.RawMessage
		if err := decoder.Decode(&field); err != nil {
			return domain.ErrInvalidAccessToken
		}
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') || len(seen) != len(allowed) {
		return domain.ErrInvalidAccessToken
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return domain.ErrInvalidAccessToken
	}
	return nil
}

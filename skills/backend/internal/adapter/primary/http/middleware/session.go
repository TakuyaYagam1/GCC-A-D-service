package middleware

import (
	"context"
	"strings"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
	"github.com/TakuyaYagam1/skills/internal/domain"
)

type principalKey struct{}
type refreshTokenKey struct{}

// Authenticator verifies one parsed access-token value and returns its principal.
type Authenticator interface {
	Authenticate(context.Context, string) (domain.Principal, error)
}

// Session validates generated security parameters and attaches request identity values.
type Session struct {
	auth Authenticator
}

// NewSession creates the request authentication middleware.
func NewSession(auth Authenticator) *Session {
	return &Session{auth: auth}
}

// HandleAccessToken verifies the bearer token parsed by the generated HTTP server.
func (s *Session) HandleAccessToken(ctx context.Context, _ api.OperationName, token api.AccessToken) (context.Context, error) {
	if s.auth == nil {
		return nil, domain.ErrInvalidAccessToken
	}
	principal, err := s.auth.Authenticate(ctx, token.Token)
	if err != nil {
		return nil, err
	}
	if principal.UserID == (domain.UserID{}) {
		return nil, domain.ErrInvalidAccessToken
	}
	return context.WithValue(ctx, principalKey{}, principal), nil
}

// HandleRefreshCookie forwards the parsed opaque refresh cookie to the auth handler.
func (s *Session) HandleRefreshCookie(ctx context.Context, _ api.OperationName, cookie api.RefreshCookie) (context.Context, error) {
	if cookie.APIKey == "" || strings.TrimSpace(cookie.APIKey) != cookie.APIKey {
		return nil, domain.ErrInvalidRefreshToken
	}
	return context.WithValue(ctx, refreshTokenKey{}, cookie.APIKey), nil
}

// CurrentPrincipal returns the verified user identity attached at ingress.
func CurrentPrincipal(ctx context.Context) (domain.Principal, error) {
	principal, ok := ctx.Value(principalKey{}).(domain.Principal)
	if !ok || principal.UserID == (domain.UserID{}) {
		return domain.Principal{}, domain.ErrInvalidAccessToken
	}
	return principal, nil
}

// CurrentRefreshToken returns the opaque cookie value parsed for an auth endpoint.
func CurrentRefreshToken(ctx context.Context) (string, error) {
	token, ok := ctx.Value(refreshTokenKey{}).(string)
	if !ok || token == "" {
		return "", domain.ErrInvalidRefreshToken
	}
	return token, nil
}

var _ api.SecurityHandler = (*Session)(nil)

package middleware

import (
	"context"
	"errors"
	"testing"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

func TestHandleAccessTokenInjectsPrincipalWithoutRoles(t *testing.T) {
	userID := domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001"))
	auth := &fakeAuthenticator{principal: domain.Principal{UserID: userID}}
	security := NewSecurityHandler(auth)

	ctx, err := security.HandleAccessToken(context.Background(), api.LoginUserOperation, api.AccessToken{
		Token: "signed-access-token",
		Roles: []string{"owner"},
	})
	if err != nil {
		t.Fatalf("HandleAccessToken: %v", err)
	}
	principal, err := CurrentPrincipal(ctx)
	if err != nil {
		t.Fatalf("CurrentPrincipal: %v", err)
	}
	if principal.UserID != userID {
		t.Fatalf("principal user id = %s, want %s", principal.UserID, userID)
	}
	if auth.calls != 1 || auth.token != "signed-access-token" {
		t.Fatalf("authentication calls/token = %d/%q, want one call for the parsed bearer token", auth.calls, auth.token)
	}
}

func TestHandleRefreshCookieAddsOnlyRefreshToken(t *testing.T) {
	security := NewSecurityHandler(&fakeAuthenticator{})
	ctx, err := security.HandleRefreshCookie(context.Background(), api.RefreshSessionOperation, api.RefreshCookie{APIKey: "opaque-refresh-token"})
	if err != nil {
		t.Fatalf("HandleRefreshCookie: %v", err)
	}
	if got, err := CurrentRefreshToken(ctx); err != nil || got != "opaque-refresh-token" {
		t.Fatalf("CurrentRefreshToken = %q, %v; want opaque-refresh-token", got, err)
	}
	if _, err := CurrentPrincipal(ctx); !errors.Is(err, domain.ErrInvalidAccessToken) {
		t.Fatalf("CurrentPrincipal error = %v, want ErrInvalidAccessToken", err)
	}
}

func TestHandleAccessTokenRejectsInvalidToken(t *testing.T) {
	security := NewSecurityHandler(&fakeAuthenticator{err: domain.ErrInvalidAccessToken})
	if _, err := security.HandleAccessToken(context.Background(), api.GetCurrentUserOperation, api.AccessToken{Token: "invalid"}); !errors.Is(err, domain.ErrInvalidAccessToken) {
		t.Fatalf("HandleAccessToken error = %v, want ErrInvalidAccessToken", err)
	}
}

type fakeAuthenticator struct {
	principal domain.Principal
	token     string
	calls     int
	err       error
}

func (a *fakeAuthenticator) Authenticate(_ context.Context, token string) (domain.Principal, error) {
	a.calls++
	a.token = token
	return a.principal, a.err
}

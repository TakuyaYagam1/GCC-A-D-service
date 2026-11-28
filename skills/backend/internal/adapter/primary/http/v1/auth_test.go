package v1

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/middleware"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

func TestLoginSetsScopedRefreshCookie(t *testing.T) {
	user := domain.User{
		ID:       domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")),
		Username: domain.Username("holder"),
	}
	auth := &authServiceStub{session: domain.Session{
		User:             user,
		AccessToken:      "signed-access-token",
		RefreshToken:     "opaque-refresh-token",
		AccessExpiresAt:  time.Date(2026, 11, 28, 12, 5, 0, 0, time.UTC),
		RefreshExpiresAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		RefreshTokenTTL:  30 * 24 * time.Hour,
	}}
	handler := NewHandler(Dependencies{Auth: auth})

	response, err := handler.LoginUser(context.Background(), &api.LoginRequest{Username: "holder", Password: "correct horse battery staple"})
	if err != nil {
		t.Fatalf("LoginUser: %v", err)
	}
	if !response.CacheControl.IsSet() || response.CacheControl.Value != "no-store" {
		t.Fatalf("Cache-Control = %#v, want no-store", response.CacheControl)
	}
	if !response.SetCookie.IsSet() {
		t.Fatal("LoginUser did not set a refresh cookie")
	}
	cookie, err := http.ParseSetCookie(response.SetCookie.Value)
	if err != nil {
		t.Fatalf("parse refresh cookie: %v", err)
	}
	if cookie.Name != "refresh_token" || cookie.Value != "opaque-refresh-token" {
		t.Fatalf("refresh cookie = %q=%q, want refresh_token=opaque-refresh-token", cookie.Name, cookie.Value)
	}
	if cookie.Path != "/api/v1/auth" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("refresh cookie flags = path:%q HttpOnly:%t SameSite:%v", cookie.Path, cookie.HttpOnly, cookie.SameSite)
	}
	if cookie.Secure {
		t.Fatal("local HTTP cookie was marked Secure without explicit configuration")
	}
	if response.Response.User.Username != "holder" || response.Response.AccessToken != "signed-access-token" {
		t.Fatalf("login response = %#v, want user and access token", response.Response)
	}
}

func TestLoginSecureCookieRequiresExplicitSetting(t *testing.T) {
	auth := &authServiceStub{session: domain.Session{
		User:             domain.User{ID: domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")), Username: domain.Username("holder")},
		AccessToken:      "signed-access-token",
		RefreshToken:     "opaque-refresh-token",
		AccessExpiresAt:  time.Date(2026, 11, 28, 12, 5, 0, 0, time.UTC),
		RefreshExpiresAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		RefreshTokenTTL:  30 * 24 * time.Hour,
	}}
	handler := NewHandler(Dependencies{Auth: auth, CookieSecure: true})
	response, err := handler.LoginUser(context.Background(), &api.LoginRequest{Username: "holder", Password: "correct horse battery staple"})
	if err != nil {
		t.Fatalf("LoginUser: %v", err)
	}
	cookie, err := http.ParseSetCookie(response.SetCookie.Value)
	if err != nil {
		t.Fatalf("parse refresh cookie: %v", err)
	}
	if !cookie.Secure {
		t.Fatal("explicit secure-cookie configuration was ignored")
	}
}

func TestLogoutRevokesAndExpiresRefreshCookie(t *testing.T) {
	auth := &authServiceStub{}
	handler := NewHandler(Dependencies{Auth: auth})
	ctx, err := middleware.NewSession(auth).HandleRefreshCookie(context.Background(), api.LogoutUserOperation, api.RefreshCookie{APIKey: "opaque-refresh-token"})
	if err != nil {
		t.Fatalf("HandleRefreshCookie: %v", err)
	}
	response, err := handler.LogoutUser(ctx)
	if err != nil {
		t.Fatalf("LogoutUser: %v", err)
	}
	if auth.logoutToken != "opaque-refresh-token" {
		t.Fatalf("Logout token = %q, want the presented refresh token", auth.logoutToken)
	}
	cookie, err := http.ParseSetCookie(response.SetCookie.Value)
	if err != nil {
		t.Fatalf("parse logout cookie: %v", err)
	}
	if cookie.Name != "refresh_token" || cookie.Value != "" || !cookie.Expires.Before(time.Now()) {
		t.Fatalf("logout cookie = %#v, want an expired refresh_token cookie", cookie)
	}
	if cookie.Path != "/api/v1/auth" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("logout cookie flags = path:%q HttpOnly:%t SameSite:%v", cookie.Path, cookie.HttpOnly, cookie.SameSite)
	}
}

type authServiceStub struct {
	session    domain.Session
	logoutToken string
}

func (a *authServiceStub) Register(context.Context, string, string) (domain.User, error) {
	return a.session.User, nil
}

func (a *authServiceStub) Login(context.Context, string, string) (domain.Session, error) {
	return a.session, nil
}

func (a *authServiceStub) Refresh(context.Context, string) (domain.Session, error) {
	return a.session, nil
}

func (a *authServiceStub) Logout(_ context.Context, token string) error {
	a.logoutToken = token
	return nil
}

func (*authServiceStub) Authenticate(context.Context, string) (domain.Principal, error) {
	return domain.Principal{}, nil
}

func (a *authServiceStub) User(context.Context, domain.UserID) (domain.User, error) {
	return a.session.User, nil
}

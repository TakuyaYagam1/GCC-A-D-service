package v1

import (
	"net/http"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

func TestSessionResponseSetsScopedRefreshCookie(t *testing.T) {
	session := domain.Session{
		User:             domain.User{ID: domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")), Username: domain.Username("holder")},
		AccessToken:      "signed-access-token",
		RefreshToken:     "opaque-refresh-token",
		AccessExpiresAt:  time.Date(2026, 11, 28, 12, 5, 0, 0, time.UTC),
		RefreshExpiresAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		RefreshTokenTTL:  30 * 24 * time.Hour,
	}
	handler := NewHandler(nil, nil, FeatureSet{}, false)
	response := handler.sessionResponse(session)
	if !response.CacheControl.IsSet() || response.CacheControl.Value != "no-store" {
		t.Fatalf("Cache-Control = %#v, want no-store", response.CacheControl)
	}
	if !response.SetCookie.IsSet() {
		t.Fatal("session response did not set a refresh cookie")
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
		t.Fatalf("session response = %#v, want user and access token", response.Response)
	}
}

func TestSessionResponseUsesSecureCookieSetting(t *testing.T) {
	session := domain.Session{
		User:             domain.User{ID: domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")), Username: domain.Username("holder")},
		AccessToken:      "signed-access-token",
		RefreshToken:     "opaque-refresh-token",
		AccessExpiresAt:  time.Date(2026, 11, 28, 12, 5, 0, 0, time.UTC),
		RefreshExpiresAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		RefreshTokenTTL:  30 * 24 * time.Hour,
	}
	handler := NewHandler(nil, nil, FeatureSet{}, true)
	response := handler.sessionResponse(session)
	cookie, err := http.ParseSetCookie(response.SetCookie.Value)
	if err != nil {
		t.Fatalf("parse refresh cookie: %v", err)
	}
	if !cookie.Secure {
		t.Fatal("secure-cookie configuration was ignored")
	}
}

func TestExpiredRefreshCookieKeepsScope(t *testing.T) {
	handler := NewHandler(nil, nil, FeatureSet{}, false)
	cookie := handler.sessionCookie("", time.Unix(1, 0).UTC(), -1)
	if cookie.Name != "refresh_token" || cookie.Value != "" || !cookie.Expires.Before(time.Now()) {
		t.Fatalf("logout cookie = %#v, want an expired refresh_token cookie", cookie)
	}
	if cookie.Path != "/api/v1/auth" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("logout cookie flags = path:%q HttpOnly:%t SameSite:%v", cookie.Path, cookie.HttpOnly, cookie.SameSite)
	}
}

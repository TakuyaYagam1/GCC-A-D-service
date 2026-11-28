package config

import (
	"testing"
	"time"
)

func TestLoadRejectsMissingPostgresDSN(t *testing.T) {
	t.Setenv("POSTGRES_DSN", " ")
	t.Setenv("PORTFOLIO_ROOT", "/var/lib/skills/portfolio")

	_, err := Load()
	if err == nil || err.Error() != "POSTGRES_DSN is required" {
		t.Fatalf("Load() error = %v, want POSTGRES_DSN is required", err)
	}
}

func TestLoadRequiresPortfolioRoot(t *testing.T) {
	t.Setenv("POSTGRES_DSN", "postgres://skills:local@localhost/skills?sslmode=disable")
	t.Setenv("PORTFOLIO_ROOT", " ")

	_, err := Load()
	if err == nil || err.Error() != "PORTFOLIO_ROOT is required" {
		t.Fatalf("Load() error = %v, want PORTFOLIO_ROOT is required", err)
	}
}

func TestLoadUsesFiveMinuteAccessTTL(t *testing.T) {
	t.Setenv("POSTGRES_DSN", "postgres://skills:local@localhost/skills?sslmode=disable")
	t.Setenv("PORTFOLIO_ROOT", "/var/lib/skills/portfolio")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.AccessTokenTTL != 5*time.Minute {
		t.Fatalf("AccessTokenTTL = %s, want 5m", cfg.AccessTokenTTL)
	}
}

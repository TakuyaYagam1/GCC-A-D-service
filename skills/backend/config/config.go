package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Config struct {
	HTTPAddr         string
	PostgresDSN      string
	PortfolioRoot    string
	AccessTokenTTL   time.Duration
	ShutdownTimeout  time.Duration
}

func Load() (Config, error) {
	postgresDSN := strings.TrimSpace(os.Getenv("POSTGRES_DSN"))
	if postgresDSN == "" {
		return Config{}, errors.New("POSTGRES_DSN is required")
	}

	portfolioRoot := strings.TrimSpace(os.Getenv("PORTFOLIO_ROOT"))
	if portfolioRoot == "" {
		return Config{}, errors.New("PORTFOLIO_ROOT is required")
	}
	if !filepath.IsAbs(portfolioRoot) {
		return Config{}, errors.New("PORTFOLIO_ROOT must be an absolute path")
	}

	httpAddr := strings.TrimSpace(os.Getenv("HTTP_ADDR"))
	if httpAddr == "" {
		httpAddr = ":8080"
	}

	return Config{
		HTTPAddr:        httpAddr,
		PostgresDSN:     postgresDSN,
		PortfolioRoot:   portfolioRoot,
		AccessTokenTTL:  5 * time.Minute,
		ShutdownTimeout: 10 * time.Second,
	}, nil
}

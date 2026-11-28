//go:build wireinject

package bootstrap

import (
	"context"
	"crypto/rand"
	"time"

	"github.com/TakuyaYagam1/skills/config"
	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/v1"
	"github.com/TakuyaYagam1/skills/internal/adapter/secondary/password"
	"github.com/TakuyaYagam1/skills/internal/adapter/secondary/postgres"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/TakuyaYagam1/skills/internal/usecase"
	"github.com/goforj/wire"
)

var appSet = wire.NewSet(
	NewPool,
	NewApp,
	postgres.NewUserStore,
	postgres.NewSessionStore,
	postgres.NewOrganizationStore,
	password.New,
	provideAuth,
	provideOrganization,
	provideAuthInitializer,
	newHandlerDependencies,
	v1.NewHandler,
	v1.NewRouter,
	wire.Bind(new(outbound.UserRepository), new(*postgres.UserStore)),
	wire.Bind(new(outbound.SessionStore), new(*postgres.SessionStore)),
	wire.Bind(new(outbound.AccessKeyStore), new(*postgres.SessionStore)),
	wire.Bind(new(outbound.OrganizationRepository), new(*postgres.OrganizationStore)),
	wire.Bind(new(outbound.InvitationStore), new(*postgres.OrganizationStore)),
	wire.Bind(new(outbound.PasswordHasher), new(*password.Hasher)),
)

func newHandlerDependencies(cfg config.Config, auth *usecase.Auth, organizations *usecase.OrganizationUseCase) v1.Dependencies {
	return v1.Dependencies{Auth: auth, Organizations: organizations, CookieSecure: cfg.SessionCookieSecure}
}

func provideAuth(cfg config.Config, users outbound.UserRepository, sessions outbound.SessionStore, keys outbound.AccessKeyStore, passwords outbound.PasswordHasher) (*usecase.Auth, error) {
	return usecase.NewAuth(usecase.AuthDependencies{
		Users:          users,
		Sessions:       sessions,
		AccessKeys:     keys,
		Passwords:      passwords,
		Clock:          systemClock{},
		Tokens:         rand.Reader,
		AccessTokenTTL: cfg.AccessTokenTTL,
	})
}

func provideOrganization(organizations outbound.OrganizationRepository, invitations outbound.InvitationStore) (*usecase.OrganizationUseCase, error) {
	return usecase.NewOrganizationUseCase(usecase.OrganizationDependencies{
		Organizations: organizations,
		Invitations:   invitations,
		Clock:         systemClock{},
		Tokens:        rand.Reader,
	})
}

func provideAuthInitializer(auth *usecase.Auth) func(context.Context) error {
	return auth.Initialize
}

type systemClock struct{}

func (systemClock) Now() time.Time {
	return time.Now()
}

func Build(config.Config) (*App, error) {
	wire.Build(appSet)
	return nil, nil
}

